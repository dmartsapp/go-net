package ping

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// readBufSize holds any ICMP message: the largest IP datagram.
const readBufSize = 1 << 16

// family is what differs between ICMP for IPv4 and ICMPv6.
type family struct {
	name    string // "IPv4" or "IPv6"
	dgram   string // icmp.ListenPacket network of the unprivileged socket
	raw     string // icmp.ListenPacket network of the raw socket
	any     string // the unspecified address, to listen on without a source
	proto   int    // IANA protocol number, for icmp.ParseMessage
	request icmp.Type
	reply   icmp.Type
}

var (
	v4 = &family{name: "IPv4", dgram: "udp4", raw: "ip4:icmp", any: "0.0.0.0", proto: 1,
		request: ipv4.ICMPTypeEcho, reply: ipv4.ICMPTypeEchoReply}
	v6 = &family{name: "IPv6", dgram: "udp6", raw: "ip6:ipv6-icmp", any: "::", proto: 58,
		request: ipv6.ICMPTypeEchoRequest, reply: ipv6.ICMPTypeEchoReply}
)

func familyOf(a netip.Addr) *family {
	if a.Is4() {
		return v4
	}
	return v6
}

// echoIDs gives every socket its own ICMP identifier, counting up from a random
// start: unique within the process, and random between processes. On macOS and
// on raw sockets every echo reply on the host reaches every ICMP socket, and the
// identifier is how a socket tells its replies from other pings'. The start
// comes from crypto/rand, so another host cannot guess it to fake replies.
var echoIDs atomic.Uint32

func init() {
	var b [4]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read does not fail: the program stops first
	echoIDs.Store(binary.BigEndian.Uint32(b[:]))
}

func nextID() int { return int(echoIDs.Add(1) & 0xffff) }

// key identifies the request an answer belongs to.
type key struct {
	addr    netip.Addr // the destination, without a zone
	id, seq uint16
}

// event is an answer read from a socket: an echo reply, or an ICMP error about
// one of the socket's requests.
type event struct {
	key     key
	at      time.Duration // clock.Now() when it was read
	ttl     int
	from    netip.Addr
	icmpErr *ICMPError // nil for an echo reply
}

// errorQueue reads the ICMP errors a Linux datagram socket queues (IP_RECVERR).
type errorQueue interface {
	drain(s *socket, buf []byte, at time.Duration) []event
}

// socket is one ICMP socket of a run.
type socket struct {
	fam  *family
	conn interface {
		WriteTo([]byte, net.Addr) (int, error)
		Close() error
	}
	p4  *ipv4.PacketConn // reads, for IPv4: the payload and the TTL
	p6  *ipv6.PacketConn // reads, for IPv6
	raw bool

	// kernelID is set when the system replaces the identifier of every request
	// with one of its own and delivers only the replies that carry it, as Linux
	// does for its datagram sockets. The identifier is then not ours to match.
	kernelID bool
	id       int
	errq     errorQueue // Linux datagram sockets only

	err error // why the socket could not be opened; nothing else is set then
}

// openSocket opens an ICMP socket for fam, bound to src unless src is the zero
// netip.Addr: the unprivileged datagram socket where the system has one (unless
// rawOnly), else or when that is refused a raw socket. On failure the socket's
// err says why, for every request that would have used it.
func openSocket(fam *family, src netip.Addr, rawOnly bool, hopLimit int) *socket {
	laddr := fam.any
	if src.IsValid() {
		laddr = src.String()
	}
	s := &socket{fam: fam, id: nextID()}
	var dgramErr error
	if !rawOnly && runtime.GOOS != "windows" {
		if dgramErr = s.listenDgram(laddr); dgramErr == nil {
			return s.configure(hopLimit)
		}
	}
	c, rawErr := icmp.ListenPacket(fam.raw, laddr)
	if rawErr != nil {
		s.err = &SocketError{Family: fam.name, Err: dgramErr, RawErr: rawErr}
		return s
	}
	s.conn, s.p4, s.p6, s.raw = c, c.IPv4PacketConn(), c.IPv6PacketConn(), true
	return s.configure(hopLimit)
}

// configure asks for the TTL of what arrives, where the system reports it, and
// sets the hop limit of what is sent.
func (s *socket) configure(hopLimit int) *socket {
	var err error
	if s.p4 != nil {
		_ = s.p4.SetControlMessage(ipv4.FlagTTL, true)
		if hopLimit > 0 {
			err = s.p4.SetTTL(hopLimit)
		}
	} else {
		_ = s.p6.SetControlMessage(ipv6.FlagHopLimit, true)
		if hopLimit > 0 {
			err = s.p6.SetHopLimit(hopLimit)
		}
	}
	if err != nil {
		s.close()
		s.err = &SocketError{Family: s.fam.name, Err: err}
	}
	return s
}

func (s *socket) close() {
	if s.conn != nil {
		_ = s.conn.Close()
	}
}

// echo returns echo request number seq, ready to send.
func (s *socket) echo(seq int, payload []byte) []byte {
	m := icmp.Message{Type: s.fam.request, Body: &icmp.Echo{ID: s.id, Seq: seq & 0xffff, Data: payload}}
	b, _ := m.Marshal(nil) // an echo always marshals; the system checksums ICMPv6
	return b
}

func (s *socket) write(b []byte, dst netip.Addr) error {
	ip, zone := dst.AsSlice(), dst.Zone()
	var to net.Addr = &net.UDPAddr{IP: ip, Zone: zone}
	if s.raw {
		to = &net.IPAddr{IP: ip, Zone: zone}
	}
	_, err := s.conn.WriteTo(b, to)
	return err
}

// read reads one ICMP message, without the IP header, into buf.
func (s *socket) read(buf []byte) (n, ttl int, src netip.Addr, err error) {
	var from net.Addr
	if s.p4 != nil {
		var cm *ipv4.ControlMessage
		n, cm, from, err = s.p4.ReadFrom(buf)
		if cm != nil {
			ttl = cm.TTL
		}
	} else {
		var cm *ipv6.ControlMessage
		n, cm, from, err = s.p6.ReadFrom(buf)
		if cm != nil {
			ttl = cm.HopLimit
		}
	}
	return n, ttl, addrOf(from), err
}

func (s *socket) drainErrors(buf []byte, at time.Duration) []event {
	if s.errq == nil {
		return nil
	}
	return s.errq.drain(s, buf, at)
}

func (s *socket) key(addr netip.Addr, id, seq int) key {
	k := key{addr: addr.WithZone(""), seq: uint16(seq)} //nolint:gosec // G115: ICMP's sequence is 16 bits: it wraps, as the packet's does
	if !s.kernelID {
		k.id = uint16(id) //nolint:gosec // G115: ICMP's identifier is 16 bits, as the packet's is
	}
	return k
}

// parse turns a message read from s into an event: an echo reply, or an ICMP
// error that quotes one of s's echo requests. Anything else is not an event.
func (s *socket) parse(b []byte, src netip.Addr) (event, bool) {
	m, err := icmp.ParseMessage(s.fam.proto, b)
	if err != nil {
		return event{}, false
	}
	var quoted []byte
	e := &ICMPError{Type: typeNumber(m.Type), Code: m.Code, IPv6: s.fam == v6, From: src}
	switch body := m.Body.(type) {
	case *icmp.Echo:
		if m.Type != s.fam.reply {
			return event{}, false
		}
		return event{key: s.key(src, body.ID, body.Seq), from: src}, true
	case *icmp.DstUnreach:
		quoted = body.Data
		if e.TooBig() && len(b) >= 8 {
			e.MTU = int(binary.BigEndian.Uint16(b[6:8])) // the next-hop MTU, RFC 1191
		}
	case *icmp.PacketTooBig:
		quoted, e.MTU = body.Data, body.MTU
	case *icmp.TimeExceeded:
		quoted = body.Data
	case *icmp.ParamProb:
		quoted = body.Data
	default:
		return event{}, false
	}
	dst, id, seq, ok := quotedEcho(s.fam, quoted)
	if !ok {
		return event{}, false
	}
	return event{key: s.key(dst, id, seq), from: src, icmpErr: e}, true
}

// quotedEcho reads the destination, identifier and sequence number of the echo
// request an ICMP error quotes: its IP header and at least the first 8 bytes of
// the ICMP message.
func quotedEcho(fam *family, d []byte) (dst netip.Addr, id, seq int, ok bool) {
	var icmpAt int
	if fam == v4 {
		if len(d) < 20 || d[0]>>4 != 4 || d[9] != 1 {
			return
		}
		icmpAt = int(d[0]&0x0f) * 4
		if icmpAt < 20 || len(d) < icmpAt+8 || d[icmpAt] != byte(ipv4.ICMPTypeEcho) {
			return
		}
		dst = netip.AddrFrom4([4]byte(d[16:20]))
	} else {
		icmpAt = 40
		if len(d) < icmpAt+8 || d[0]>>4 != 6 || d[6] != 58 || d[icmpAt] != byte(ipv6.ICMPTypeEchoRequest) {
			return
		}
		dst = netip.AddrFrom16([16]byte(d[24:40]))
	}
	id = int(binary.BigEndian.Uint16(d[icmpAt+4:]))
	seq = int(binary.BigEndian.Uint16(d[icmpAt+6:]))
	return dst, id, seq, true
}

func typeNumber(t icmp.Type) int {
	switch t := t.(type) {
	case ipv4.ICMPType:
		return int(t)
	case ipv6.ICMPType:
		return int(t)
	}
	return -1
}

func addrOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch a := a.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.IPAddr:
		ip = a.IP
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}
