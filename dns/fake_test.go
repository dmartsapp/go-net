package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// A fake DNS server: UDP and TCP on one loopback port.

type resource = dnsmessage.Resource

type request struct {
	msg  dnsmessage.Message
	tcp  bool
	from net.Addr
}

type fakeDNS struct {
	addr netip.AddrPort
	mu   sync.Mutex
	seen []request
}

func (f *fakeDNS) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]request(nil), f.seen...)
}

// startFakeDNS answers each request with the packets handle returns (none: say
// nothing). The same handler serves UDP and TCP.
func startFakeDNS(t *testing.T, handle func(request) [][]byte) *fakeDNS {
	t.Helper()
	var udp net.PacketConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp4", u.LocalAddr().String()); err == nil {
			udp, tcp = u, l
			break
		}
		_ = u.Close()
	}
	if udp == nil {
		t.Skip("could not get the same UDP and TCP port on loopback")
	}
	f := &fakeDNS{addr: udp.LocalAddr().(*net.UDPAddr).AddrPort()}
	t.Cleanup(func() { _ = udp.Close(); _ = tcp.Close() })
	record := func(r request) {
		f.mu.Lock()
		f.seen = append(f.seen, r)
		f.mu.Unlock()
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			go func(r request) {
				record(r)
				for _, p := range handle(r) {
					_, _ = udp.WriteTo(p, r.from)
				}
			}(request{msg: m, from: from})
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				var m dnsmessage.Message
				if m.Unpack(body) != nil {
					return
				}
				r := request{msg: m, tcp: true, from: c.RemoteAddr()}
				record(r)
				for _, p := range handle(r) {
					frame := make([]byte, 2, 2+len(p))
					binary.BigEndian.PutUint16(frame, uint16(len(p)))
					_, _ = c.Write(append(frame, p...))
				}
			}(c)
		}
	}()
	return f
}

// fakeSystemServers makes SystemServers return servers for one test.
func fakeSystemServers(t *testing.T, servers ...netip.AddrPort) {
	t.Helper()
	old := systemServers
	systemServers = func(context.Context) ([]netip.AddrPort, error) { return servers, nil }
	t.Cleanup(func() { systemServers = old })
}

// closedPort is a loopback UDP port nobody listens on.
func closedPort(t *testing.T) netip.AddrPort {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := c.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = c.Close()
	return ap
}

func nm(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func rrHeader(name string, t Type, ttl uint32) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: nm(name), Type: t, Class: dnsmessage.ClassINET, TTL: ttl}
}

func aRR(name, ip string, ttl uint32) resource {
	return resource{Header: rrHeader(name, dnsmessage.TypeA, ttl), Body: &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()}}
}

func ptrRR(name, target string) resource {
	return resource{Header: rrHeader(name, dnsmessage.TypePTR, 60), Body: &dnsmessage.PTRResource{PTR: nm(target)}}
}

func nsRR(owner, host string) resource {
	return resource{Header: rrHeader(owner, dnsmessage.TypeNS, 3600), Body: &dnsmessage.NSResource{NS: nm(host)}}
}

func soaRR(name string, ttl uint32) resource {
	return resource{Header: rrHeader(name, dnsmessage.TypeSOA, ttl), Body: &dnsmessage.SOAResource{
		NS: nm("ns1.example.com."), MBox: nm("hostmaster.example.com."), Serial: 2026092101, Refresh: 7200, Retry: 3600, Expire: 1209600, MinTTL: 300}}
}

// reply builds the answer to req: its ID and question, and the sections given.
// mods change the message before it is packed.
func reply(req request, rcode dnsmessage.RCode, answers, authority []resource, mods ...func(*dnsmessage.Message)) []byte {
	m := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: req.msg.ID, Response: true, RecursionDesired: req.msg.RecursionDesired, RecursionAvailable: true, RCode: rcode},
		Questions:   req.msg.Questions,
		Answers:     answers,
		Authorities: authority,
	}
	for _, mod := range mods {
		mod(&m)
	}
	p, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return p
}

// answering is a handler that answers every question with an A record.
func answering(ip string) func(request) [][]byte {
	return func(r request) [][]byte {
		q := r.msg.Questions[0]
		return [][]byte{reply(r, dnsmessage.RCodeSuccess, []resource{aRR(q.Name.String(), ip, 30)}, nil)}
	}
}
