package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func client(f *fakeDNS) *Client {
	return &Client{Servers: []netip.AddrPort{f.addr}, Timeout: 2 * time.Second}
}

func TestQueryAnswer(t *testing.T) {
	f := startFakeDNS(t, answering("192.0.2.1"))
	a, err := client(f).Query(context.Background(), "Example.COM", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if a.Err() != nil || a.Name != "Example.COM." || a.Server != f.addr || a.Transport != "udp" || a.RetriedTCP || a.Took <= 0 {
		t.Errorf("answer %+v, Err %v", a, a.Err())
	}
	recs := Records(a.Msg.Answers)
	if len(recs) != 1 || recs[0].Data != "192.0.2.1" || recs[0].Type != "A" || recs[0].TTL != 30 {
		t.Errorf("records %+v", recs)
	}
	if got := strings.Join(Flags(a.Msg.Header), " "); got != "qr rd ra" {
		t.Errorf("flags %q", got)
	}
}

func TestQueryRefusesBadNames(t *testing.T) {
	if _, err := (&Client{Servers: []netip.AddrPort{closedPort(t)}}).Query(context.Background(), "bad name", dnsmessage.TypeA); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("err = %v", err)
	}
}

func TestNegativeAnswers(t *testing.T) {
	cname := resource{Header: rrHeader("nope.example.com.", dnsmessage.TypeCNAME, 60), Body: &dnsmessage.CNAMEResource{CNAME: nm("elsewhere.example.net.")}}
	for _, c := range []struct {
		name   string
		rcode  dnsmessage.RCode
		answer []resource
		want   string
	}{
		{"nxdomain", dnsmessage.RCodeNameError, nil, "no such domain (NXDOMAIN): nope.example.com. does not exist"},
		{"no data", dnsmessage.RCodeSuccess, nil, "no A records: nope.example.com. exists but has none of this type"},
		{"only a cname", dnsmessage.RCodeSuccess, []resource{cname}, "no A records: nope.example.com. is an alias (CNAME) whose target has none"},
		{"servfail", dnsmessage.RCodeServerFailure, nil, "the server failed to answer (SERVFAIL)"},
		{"refused", dnsmessage.RCodeRefused, nil, "the server refused to answer (REFUSED)"},
		{"notimp", dnsmessage.RCodeNotImplemented, nil, "the server answered with NOTIMP"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := startFakeDNS(t, func(r request) [][]byte {
				return [][]byte{reply(r, c.rcode, c.answer, []resource{soaRR("example.com.", 300)})}
			})
			a, err := client(f).Query(context.Background(), "nope.example.com", dnsmessage.TypeA)
			if err != nil {
				t.Fatalf("Query: %v (a negative answer is still an answer)", err)
			}
			if a.Err() == nil || a.Err().Error() != c.want {
				t.Errorf("Err() = %v, want %q", a.Err(), c.want)
			}
			if len(Records(a.Msg.Authorities)) != 1 {
				t.Errorf("authority section lost: %+v", a.Msg.Authorities)
			}
		})
	}
}

func TestTruncatedAnswerIsAskedAgainOverTCP(t *testing.T) {
	f := startFakeDNS(t, func(r request) [][]byte {
		if !r.tcp {
			return [][]byte{reply(r, dnsmessage.RCodeSuccess, nil, nil, func(m *dnsmessage.Message) { m.Truncated = true })}
		}
		return answering("192.0.2.7")(r)
	})
	a, err := client(f).Query(context.Background(), "big.example.com", dnsmessage.TypeA)
	if err != nil || a.Transport != "tcp" || !a.RetriedTCP || a.Err() != nil {
		t.Fatalf("answer %+v, err %v", a, err)
	}
	if reqs := f.requests(); len(reqs) != 2 || reqs[0].tcp || !reqs[1].tcp {
		t.Errorf("wanted one UDP then one TCP request, got %+v", reqs)
	}
}

func TestTCPOnly(t *testing.T) {
	f := startFakeDNS(t, answering("192.0.2.1"))
	c := client(f)
	c.TCP = true
	a, err := c.Query(context.Background(), "example.com", dnsmessage.TypeA)
	if err != nil || a.Transport != "tcp" || a.RetriedTCP {
		t.Fatalf("answer %+v, err %v", a, err)
	}
	for _, r := range f.requests() {
		if !r.tcp {
			t.Error("a UDP query was sent with TCP set")
		}
	}
}

func TestEDNSAndRecursion(t *testing.T) {
	f := startFakeDNS(t, answering("192.0.2.1"))
	c := client(f)
	_, _ = c.Query(context.Background(), "example.com", dnsmessage.TypeA)
	c.NoRecurse = true
	_, _ = c.Query(context.Background(), "example.com", dnsmessage.TypeA)
	reqs := f.requests()
	if len(reqs) != 2 {
		t.Fatalf("got %d requests", len(reqs))
	}
	if !reqs[0].msg.RecursionDesired || reqs[1].msg.RecursionDesired {
		t.Errorf("recursion desired: default %v (want true), NoRecurse %v (want false)", reqs[0].msg.RecursionDesired, reqs[1].msg.RecursionDesired)
	}
	opt := reqs[0].msg.Additionals
	if len(opt) != 1 || opt[0].Header.Type != dnsmessage.TypeOPT || int(opt[0].Header.Class) != ednsPayload {
		t.Errorf("no EDNS option announcing %d bytes: %+v", ednsPayload, opt)
	}
}

func TestAsksAgainWithoutEDNSWhenRejected(t *testing.T) {
	f := startFakeDNS(t, func(r request) [][]byte {
		if len(r.msg.Additionals) > 0 {
			return [][]byte{reply(r, dnsmessage.RCodeFormatError, nil, nil)}
		}
		return answering("192.0.2.1")(r)
	})
	a, err := client(f).Query(context.Background(), "example.com", dnsmessage.TypeA)
	if err != nil || a.Err() != nil {
		t.Fatalf("answer %+v, err %v", a, err)
	}
	if reqs := f.requests(); len(reqs) != 2 || len(reqs[1].msg.Additionals) != 0 {
		t.Errorf("wanted a second query without EDNS, got %+v", reqs)
	}
}

func TestIgnoresRepliesThatAreNotTheAnswer(t *testing.T) {
	f := startFakeDNS(t, func(r request) [][]byte {
		bad := func(mod func(*dnsmessage.Message)) []byte {
			return reply(r, dnsmessage.RCodeSuccess, []resource{aRR("example.com.", "203.0.113.66", 30)}, nil, mod)
		}
		return [][]byte{
			bad(func(m *dnsmessage.Message) { m.ID ^= 0xffff }),
			bad(func(m *dnsmessage.Message) {
				m.Questions = []dnsmessage.Question{{Name: nm("evil.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
			}),
			bad(func(m *dnsmessage.Message) { m.Response = false }),
			[]byte("this is not a dns message"),
			answering("192.0.2.1")(r)[0],
		}
	})
	a, err := client(f).Query(context.Background(), "example.com", dnsmessage.TypeA)
	if err != nil || Records(a.Msg.Answers)[0].Data != "192.0.2.1" {
		t.Fatalf("a reply that was not the answer was believed: %+v, %v", a, err)
	}
}

func TestIgnoresAForgedReplyFromAnotherSource(t *testing.T) {
	f := startFakeDNS(t, func(r request) [][]byte {
		if spoofer, err := net.ListenPacket("udp4", "127.0.0.1:0"); err == nil {
			defer func() { _ = spoofer.Close() }()
			_, _ = spoofer.WriteTo(reply(r, dnsmessage.RCodeSuccess, []resource{aRR("example.com.", "203.0.113.66", 30)}, nil), r.from)
			time.Sleep(100 * time.Millisecond)
		}
		return answering("192.0.2.1")(r)
	})
	a, err := client(f).Query(context.Background(), "example.com", dnsmessage.TypeA)
	if err != nil || Records(a.Msg.Answers)[0].Data != "192.0.2.1" {
		t.Fatalf("a forged reply was believed: %+v, %v", a, err)
	}
}

func TestSilenceIsATimeout(t *testing.T) {
	silent := startFakeDNS(t, func(request) [][]byte { return nil })
	c := client(silent)
	c.Timeout = 300 * time.Millisecond
	start := time.Now()
	_, err := c.Query(context.Background(), "example.com", dnsmessage.TypeA)
	var noAnswer *NoAnswerError
	if !errors.As(err, &noAnswer) || len(noAnswer.Skipped) != 1 || !strings.Contains(err.Error(), "i/o timeout") || time.Since(start) > 2*time.Second {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}

	noise := startFakeDNS(t, func(r request) [][]byte {
		return [][]byte{reply(r, dnsmessage.RCodeSuccess, nil, nil, func(m *dnsmessage.Message) { m.ID ^= 1 })}
	})
	c = client(noise)
	c.Timeout = 300 * time.Millisecond
	if _, err := c.Query(context.Background(), "example.com", dnsmessage.TypeA); err == nil || !strings.Contains(err.Error(), "ignored 1 reply(ies)") {
		t.Errorf("err = %v", err)
	}
}

func TestMalformedReplyOverTCP(t *testing.T) {
	f := startFakeDNS(t, func(request) [][]byte { return [][]byte{[]byte("garbage")} })
	c := client(f)
	c.TCP = true
	if _, err := c.Query(context.Background(), "example.com", dnsmessage.TypeA); err == nil || !strings.Contains(err.Error(), "malformed reply") {
		t.Errorf("err = %v", err)
	}
}

func TestSkipsServersThatDoNotAnswer(t *testing.T) {
	dead := closedPort(t)
	live := startFakeDNS(t, answering("192.0.2.1"))
	fakeSystemServers(t, dead, live.addr)
	a, err := (&Client{Timeout: 2 * time.Second}).Query(context.Background(), "example.com", dnsmessage.TypeA)
	if err != nil || a.Server != live.addr || len(a.Skipped) != 1 || a.Skipped[0].Server != dead {
		t.Fatalf("answer %+v, err %v", a, err)
	}
	// Windows does not report the ICMP "port unreachable" on UDP sockets (Go
	// turns that off), so a dead server there is a timeout, not a refusal.
	if s := a.Skipped[0].String(); !strings.HasPrefix(s, dead.String()+" (") || !strings.Contains(s, "refused") && runtime.GOOS != "windows" {
		t.Errorf("skipped server shown as %q", s)
	}

	fakeSystemServers(t, dead, closedPort(t))
	_, err = (&Client{Timeout: 2 * time.Second}).Query(context.Background(), "example.com", dnsmessage.TypeA)
	if err == nil || !strings.HasPrefix(err.Error(), "no DNS server answered: "+dead.String()) {
		t.Errorf("err = %v", err)
	}
}

func TestNetworkPicksTheServers(t *testing.T) {
	v6, v4 := netip.MustParseAddrPort("[2001:db8::53]:53"), netip.MustParseAddrPort("192.0.2.53:53")
	fakeSystemServers(t, v6, v4)
	for network, want := range map[string]netip.AddrPort{"ip4": v4, "ip6": v6} {
		got, err := (&Client{Network: network}).servers(context.Background())
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("%s: servers %v, err %v", network, got, err)
		}
	}
	fakeSystemServers(t, v4)
	if _, err := (&Client{Network: "ip6"}).servers(context.Background()); err == nil || !strings.Contains(err.Error(), "none of this machine's DNS servers (192.0.2.53:53) is an IPv6 address") {
		t.Errorf("err = %v", err)
	}
	if _, err := (&Client{Network: "ip6", Servers: []netip.AddrPort{v4}}).servers(context.Background()); err == nil || !strings.Contains(err.Error(), "the given DNS servers") {
		t.Errorf("err = %v", err)
	}
}

func TestQueryIsCutShortByItsContext(t *testing.T) {
	silent := startFakeDNS(t, func(request) [][]byte { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := (&Client{Servers: []netip.AddrPort{silent.addr}, Timeout: 10 * time.Second}).Query(ctx, "example.com", dnsmessage.TypeA)
	if !errors.Is(err, context.Canceled) || time.Since(start) > 2*time.Second {
		t.Errorf("err = %v after %v", err, time.Since(start))
	}
}

func TestQuerySource(t *testing.T) {
	f := startFakeDNS(t, answering("192.0.2.1"))
	c := client(f)
	c.Source = func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil }
	if _, err := c.Query(context.Background(), "example.com", dnsmessage.TypeA); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("no such interface")
	c.Source = func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, boom }
	_, err := c.Query(context.Background(), "example.com", dnsmessage.TypeA)
	var noAnswer *NoAnswerError
	if !errors.As(err, &noAnswer) || !errors.Is(noAnswer.Skipped[0].Err, boom) {
		t.Errorf("err = %v", err)
	}
}

func TestSystemServersFromTheRealResolver(t *testing.T) {
	servers, err := SystemServers(context.Background())
	if err != nil {
		t.Skipf("no DNS configuration here: %v", err)
	}
	for _, s := range servers {
		if !s.IsValid() || s.Port() == 0 {
			t.Errorf("server %v", s)
		}
	}
}
