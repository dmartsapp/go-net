package ping

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// listenDgram opens Linux's unprivileged ICMP datagram socket ("ping socket"),
// open to the groups in net.ipv4.ping_group_range. It is opened here rather
// than by icmp.ListenPacket to turn on IP_RECVERR: without it the socket says
// nothing about ICMP errors, and an unreachable destination looks the same as
// one that does not answer.
func (s *socket) listenDgram(laddr string) error {
	domain, proto, level, opt := unix.AF_INET, unix.IPPROTO_ICMP, unix.SOL_IP, unix.IP_RECVERR
	if s.fam == v6 {
		domain, proto, level, opt = unix.AF_INET6, unix.IPPROTO_ICMPV6, unix.SOL_IPV6, unix.IPV6_RECVERR
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	if err := unix.SetsockoptInt(fd, level, opt, 1); err != nil {
		_ = unix.Close(fd)
		return os.NewSyscallError("setsockopt", err)
	}
	sa, err := sockaddr(s.fam, laddr)
	if err == nil {
		err = os.NewSyscallError("bind", unix.Bind(fd, sa))
	}
	if err != nil {
		_ = unix.Close(fd)
		return err
	}
	f := os.NewFile(uintptr(fd), "icmp")
	c, err := net.FilePacketConn(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	rc, err := c.(syscall.Conn).SyscallConn()
	if err != nil {
		_ = c.Close()
		return err
	}
	s.conn, s.kernelID, s.errq = c, true, linuxErrors{rc}
	if s.fam == v4 {
		s.p4 = ipv4.NewPacketConn(c)
	} else {
		s.p6 = ipv6.NewPacketConn(c)
	}
	return nil
}

func sockaddr(fam *family, laddr string) (unix.Sockaddr, error) {
	a, err := netip.ParseAddr(laddr)
	if err != nil {
		return nil, err
	}
	if fam == v4 {
		return &unix.SockaddrInet4{Addr: a.As4()}, nil
	}
	sa := &unix.SockaddrInet6{Addr: a.As16()}
	if zone := a.Zone(); zone != "" {
		if ifi, err := net.InterfaceByName(zone); err == nil {
			sa.ZoneId = uint32(ifi.Index) //nolint:gosec // G115: an index the kernel gave: 1 to MaxInt32
		} else if n, nerr := strconv.ParseUint(zone, 10, 32); nerr == nil {
			sa.ZoneId = uint32(n)
		} else {
			return nil, err
		}
	}
	return sa, nil
}

// sizeofSockExtendedErr is the size of struct sock_extended_err (unix.SockExtendedErr).
const sizeofSockExtendedErr = 16

// linuxErrors reads a datagram socket's error queue.
type linuxErrors struct{ rc syscall.RawConn }

// drain reads every ICMP error queued on the socket, without waiting.
func (q linuxErrors) drain(s *socket, buf []byte, at time.Duration) []event {
	var evs []event
	oob := make([]byte, 512)
	for {
		var n, oobn int
		var from unix.Sockaddr
		var rerr error
		err := q.rc.Read(func(fd uintptr) bool {
			n, oobn, _, from, rerr = unix.Recvmsg(int(fd), buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			return true
		})
		if err != nil || rerr != nil {
			return evs // EAGAIN: the queue is empty
		}
		if ev, ok := s.parseQueued(buf[:n], oob[:oobn], from); ok {
			ev.at = at
			evs = append(evs, ev)
		}
	}
}

// parseQueued turns one error-queue message into an event. The message is the
// echo request the error was about, from its ICMP header on; its address is
// the request's destination, and a control message describes the error
// (struct sock_extended_err, followed by the address of who sent it).
func (s *socket) parseQueued(payload, oob []byte, from unix.Sockaddr) (event, bool) {
	if len(payload) < 8 {
		return event{}, false
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return event{}, false
	}
	for _, m := range msgs {
		v4err := m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_RECVERR
		v6err := m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_RECVERR
		if !v4err && !v6err || len(m.Data) < sizeofSockExtendedErr {
			continue
		}
		origin := m.Data[4]
		if origin != unix.SO_EE_ORIGIN_ICMP && origin != unix.SO_EE_ORIGIN_ICMP6 {
			continue // a local error, not an ICMP message
		}
		e := &ICMPError{
			Type: int(m.Data[5]),
			Code: int(m.Data[6]),
			IPv6: origin == unix.SO_EE_ORIGIN_ICMP6,
			From: offender(m.Data[sizeofSockExtendedErr:]),
		}
		if e.TooBig() {
			e.MTU = int(binary.NativeEndian.Uint32(m.Data[8:12])) // ee_info
		}
		seq := int(binary.BigEndian.Uint16(payload[6:8]))
		return event{key: s.key(sockaddrAddr(from), 0, seq), from: e.From, icmpErr: e}, true
	}
	return event{}, false
}

// offender reads the sockaddr after a sock_extended_err (SO_EE_OFFENDER).
func offender(b []byte) netip.Addr {
	if len(b) < 2 {
		return netip.Addr{}
	}
	switch binary.NativeEndian.Uint16(b[0:2]) {
	case unix.AF_INET:
		if len(b) >= 8 {
			return netip.AddrFrom4([4]byte(b[4:8]))
		}
	case unix.AF_INET6:
		if len(b) >= 24 {
			return netip.AddrFrom16([16]byte(b[8:24])).Unmap()
		}
	}
	return netip.Addr{}
}

func sockaddrAddr(sa unix.Sockaddr) netip.Addr {
	switch sa := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrFrom4(sa.Addr)
	case *unix.SockaddrInet6:
		return netip.AddrFrom16(sa.Addr).Unmap()
	}
	return netip.Addr{}
}
