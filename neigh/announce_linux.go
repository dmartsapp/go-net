//go:build linux

package neigh

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// This file talks to the link: ARP over a packet socket, neighbour discovery
// over a raw ICMPv6 socket. Ported from theLB's announcer.

const (
	ethPARP    = 0x0806
	arpLen     = 28
	icmpNS     = 135
	icmpNA     = 136
	optSLLA    = 1
	optTLLA    = 2
	naOverride = 0x20
)

var broadcast = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func unsupported() error { return nil }

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// AnnounceAsRoot sends one round of announcements that ip is here, so the
// link's switches and hosts update their tables at once (after a failover,
// say): for IPv4 a gratuitous ARP request and then a gratuitous reply, for
// IPv6 an unsolicited Neighbor Advertisement with the override flag, to all
// nodes (ff02::1). Repeat it a few times, a second or so apart: switches and
// hosts miss single packets.
//
// It is sent on the interface that has ip (or [On]'s), as its MAC (or
// [MAC]'s). The interface is chosen as [On] describes, and the choice fails (before
// anything is sent) when no interface but loopback leads to ip. An interface without a hardware address needs MAC. ip
// need not be an address of this machine for IPv4; for IPv6 the advertisement
// is sent from ip, so it must be.
//
// It needs root (CAP_NET_RAW for the packet socket); without it the error
// wraps syscall.EPERM.
func AnnounceAsRoot(ip netip.Addr, opts ...Option) error {
	s := options(opts)
	ifc, err := link(ip, s.on)
	if err != nil {
		return err
	}
	mac, err := s.hardwareOf(ifc)
	if err != nil {
		return err
	}
	index := ifc.Index
	vip := ip.Unmap().WithZone("")
	if vip.Is4() {
		fd, err := arpSocket(index)
		if err != nil {
			return err
		}
		defer func() { _ = syscall.Close(fd) }()
		for _, op := range []uint16{1, 2} {
			tha := net.HardwareAddr(make([]byte, 6))
			if op == 2 {
				tha = mac
			}
			if err := sendARP(fd, index, op, mac, vip, tha, vip); err != nil {
				return err
			}
		}
		return nil
	}
	fd, err := icmp6Socket(index, vip)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	msg := make([]byte, 24, 32)
	msg[0] = icmpNA
	msg[4] = naOverride
	copy(msg[8:24], vip.AsSlice())
	msg = append(msg, optTLLA, 1)
	msg = append(msg, mac...)
	all := netip.MustParseAddr("ff02::1")
	return syscall.Sendto(fd, msg, 0, &syscall.SockaddrInet6{Addr: all.As16(), ZoneId: uint32(index)}) //nolint:gosec // G115: an index the kernel gave: 1 to MaxInt32
}

func probeARP(index int, mac net.HardwareAddr, vips []netip.Addr, out map[netip.Addr]net.HardwareAddr) (func(deadline time.Time, wait time.Duration) error, error) {
	// The socket is opened here, on the caller's thread - so in its network
	// namespace - and read from wherever the returned function runs.
	fd, err := arpSocket(index)
	if err != nil {
		return nil, err
	}
	return func(deadline time.Time, wait time.Duration) error {
		defer func() { _ = syscall.Close(fd) }()
		want := map[netip.Addr]bool{}
		for _, v := range vips {
			want[v] = true
		}
		ask := func(vs []netip.Addr) error {
			for _, v := range vs {
				if err := sendARP(fd, index, 1, mac, netip.IPv4Unspecified(), make([]byte, 6), v); err != nil {
					return err
				}
			}
			return nil
		}
		if err := ask(vips); err != nil {
			return err
		}
		again := time.Now().Add(wait / 3)
		buf := make([]byte, 1500)
		for time.Now().Before(deadline) && len(unanswered(vips, out)) > 0 {
			if !again.IsZero() && time.Now().After(again) {
				again = time.Time{}
				if err := ask(unanswered(vips, out)); err != nil {
					return err
				}
			}
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
					continue
				}
				return fmt.Errorf("neigh: reading ARP: %w", err)
			}
			if n < arpLen || binary.BigEndian.Uint16(buf[2:4]) != 0x0800 || buf[4] != 6 || buf[5] != 4 {
				continue
			}
			sha := net.HardwareAddr(buf[8:14])
			spa, _ := netip.AddrFromSlice(buf[14:18])
			if want[spa] && !bytes.Equal(sha, mac) {
				if _, ok := out[spa]; !ok {
					out[spa] = slices.Clone(sha)
				}
			}
		}
		return nil
	}, nil
}

func probeNS(index int, mac net.HardwareAddr, src netip.Addr, vips []netip.Addr, out map[netip.Addr]net.HardwareAddr) (func(deadline time.Time, wait time.Duration) error, error) {
	// The socket is opened here, on the caller's thread - so in its network
	// namespace - and read from wherever the returned function runs.
	fd, err := icmp6Socket(index, src)
	if err != nil {
		return nil, err
	}
	return func(deadline time.Time, wait time.Duration) error {
		defer func() { _ = syscall.Close(fd) }()
		want := map[netip.Addr]bool{}
		for _, v := range vips {
			want[v] = true
		}
		ask := func(vs []netip.Addr) error {
			for _, vip := range vs {
				msg := make([]byte, 24, 32)
				msg[0] = icmpNS
				copy(msg[8:24], vip.AsSlice())
				msg = append(msg, optSLLA, 1)
				msg = append(msg, mac...)
				v := vip.As16()
				solicited := [16]byte{0xff, 0x02, 10: 0, 11: 0x01, 12: 0xff, 13: v[13], 14: v[14], 15: v[15]}
				if err := sendto(fd, msg, &syscall.SockaddrInet6{Addr: solicited, ZoneId: uint32(index)}, "sending a neighbor solicitation"); err != nil { //nolint:gosec // G115: an index the kernel gave: 1 to MaxInt32
					return err
				}
			}
			return nil
		}
		if err := ask(vips); err != nil {
			return err
		}
		again := time.Now().Add(wait / 3)
		buf := make([]byte, 1500)
		for time.Now().Before(deadline) && len(unanswered(vips, out)) > 0 {
			if !again.IsZero() && time.Now().After(again) {
				again = time.Time{}
				if err := ask(unanswered(vips, out)); err != nil {
					return err
				}
			}
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
					continue
				}
				return fmt.Errorf("neigh: reading ICMPv6: %w", err)
			}
			if n < 24 || buf[0] != icmpNA {
				continue
			}
			target, _ := netip.AddrFromSlice(buf[8:24])
			if !want[target] {
				continue
			}
			var who net.HardwareAddr // nil: the answer did not say
			for o := buf[24:n]; len(o) >= 8 && o[1] > 0 && int(o[1])*8 <= len(o); o = o[int(o[1])*8:] {
				if o[0] == optTLLA {
					who = slices.Clone(net.HardwareAddr(o[2:8]))
				}
			}
			if !bytes.Equal(who, mac) {
				if _, ok := out[target]; !ok {
					out[target] = who
				}
			}
		}
		return nil
	}, nil
}

func arpSocket(index int) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(ethPARP)))
	if err != nil {
		return -1, fmt.Errorf("neigh: an ARP socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPARP), Ifindex: index}); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("neigh: an ARP socket: %w", err)
	}
	tv := syscall.Timeval{Usec: 100000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return fd, nil
}

func sendARP(fd, index int, op uint16, sha net.HardwareAddr, spa netip.Addr, tha net.HardwareAddr, tpa netip.Addr) error {
	p := make([]byte, arpLen)
	binary.BigEndian.PutUint16(p[0:2], 1)      // Ethernet
	binary.BigEndian.PutUint16(p[2:4], 0x0800) // IPv4
	p[4], p[5] = 6, 4
	binary.BigEndian.PutUint16(p[6:8], op)
	copy(p[8:14], sha)
	copy(p[14:18], spa.AsSlice())
	copy(p[18:24], tha)
	copy(p[24:28], tpa.AsSlice())
	to := &syscall.SockaddrLinklayer{Protocol: htons(ethPARP), Ifindex: index, Halen: 6}
	copy(to.Addr[:], broadcast)
	return sendto(fd, p, to, "sending ARP")
}

// sendto sends, waiting a little while the interface's queue is full: a probe
// of thousands of VIPs sends as many packets at once.
func sendto(fd int, p []byte, to syscall.Sockaddr, what string) error {
	for i := 0; ; i++ {
		err := syscall.Sendto(fd, p, 0, to)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.ENOBUFS) && !errors.Is(err, syscall.EAGAIN) || i == 100 {
			return fmt.Errorf("neigh: %s: %w", what, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// icmp6Socket is a raw ICMPv6 socket sending from src on the interface, with
// the hop limit neighbour discovery needs; the kernel computes the checksum.
func icmp6Socket(index int, src netip.Addr) (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return -1, fmt.Errorf("neigh: an ICMPv6 socket: %w", err)
	}
	for _, o := range []struct{ opt, v int }{{syscall.IPV6_MULTICAST_HOPS, 255}, {syscall.IPV6_UNICAST_HOPS, 255}, {syscall.IPV6_MULTICAST_IF, index}, {syscall.IPV6_MULTICAST_LOOP, 0}} {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, o.opt, o.v); err != nil {
			_ = syscall.Close(fd)
			return -1, fmt.Errorf("neigh: an ICMPv6 socket: %w", err)
		}
	}
	sa := &syscall.SockaddrInet6{Addr: src.As16()}
	if src.IsLinkLocalUnicast() {
		sa.ZoneId = uint32(index) //nolint:gosec // G115: an index the kernel gave: 1 to MaxInt32
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("neigh: an ICMPv6 socket from %s: %w", src, err)
	}
	tv := syscall.Timeval{Usec: 100000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return fd, nil
}

// unanswered is the addresses of want that out has no answer for.
func unanswered(want []netip.Addr, out map[netip.Addr]net.HardwareAddr) []netip.Addr {
	var left []netip.Addr
	for _, v := range want {
		if _, ok := out[v]; !ok {
			left = append(left, v)
		}
	}
	return left
}
