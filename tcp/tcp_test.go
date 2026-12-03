package tcp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func listen(t *testing.T, network, addr string) netip.AddrPort {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort()
}

// closedPort is a loopback port nothing listens on.
func closedPort(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := l.Addr().(*net.TCPAddr).AddrPort()
	_ = l.Close()
	return ap
}

func TestOpen(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(addr, func(t *testing.T) {
			dst := listen(t, "tcp", addr)
			r := (&Checker{Timeout: 2 * time.Second}).Check(context.Background(), dst)
			if r.Err != nil || r.State() != Open {
				t.Fatalf("%s: %v (state %v)", dst, r.Err, r.State())
			}
			if r.Took <= 0 || r.Local.Addr() != dst.Addr() || r.Local.Port() == 0 || r.Start.IsZero() {
				t.Errorf("%s: result %+v", dst, r)
			}
			if !strings.Contains(r.String(), " open in ") {
				t.Errorf("String() = %q", r.String())
			}
		})
	}
}

func TestClosed(t *testing.T) {
	r := (&Checker{Timeout: 2 * time.Second}).Check(context.Background(), closedPort(t))
	if r.Err == nil || r.State() != Closed {
		t.Fatalf("got %v, state %v; want refused", r.Err, r.State())
	}
	if !strings.Contains(r.String(), " closed after ") {
		t.Errorf("String() = %q", r.String())
	}
}

func TestNoAnswerIsFiltered(t *testing.T) {
	start := time.Now()
	r := (&Checker{Timeout: 300 * time.Millisecond}).Check(context.Background(), netip.MustParseAddrPort("192.0.2.1:443"))
	if time.Since(start) > 2*time.Second {
		t.Errorf("took %v with a 300ms timeout", time.Since(start))
	}
	switch r.State() {
	case Filtered, Unreachable: // TEST-NET-1 has no route on some networks
	default:
		t.Fatalf("got %v, state %v", r.Err, r.State())
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := (&Checker{}).Check(ctx, netip.MustParseAddrPort("192.0.2.1:443"))
	if !errors.Is(r.Err, context.Canceled) || r.State() != Failed {
		t.Fatalf("got %v, state %v", r.Err, r.State())
	}
}

func TestSource(t *testing.T) {
	dst := listen(t, "tcp4", "127.0.0.1:0")
	from := func(a netip.Addr, err error) func(netip.Addr) (netip.Addr, error) {
		return func(netip.Addr) (netip.Addr, error) { return a, err }
	}
	if r := (&Checker{Source: from(netip.MustParseAddr("127.0.0.1"), nil)}).Check(context.Background(), dst); r.Err != nil || r.Local.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("bound to 127.0.0.1: %+v", r)
	}
	boom := errors.New("no such interface")
	if r := (&Checker{Source: from(netip.Addr{}, boom)}).Check(context.Background(), dst); !errors.Is(r.Err, boom) || r.State() != Failed {
		t.Errorf("Source error: %+v", r)
	}
	if r := (&Checker{Source: from(netip.MustParseAddr("192.0.2.55"), nil)}).Check(context.Background(), dst); r.Err == nil {
		t.Error("connected from an address this machine does not have")
	}
}

func TestStateNames(t *testing.T) {
	want := map[State]string{Open: "open", Closed: "closed", Filtered: "filtered", Unreachable: "unreachable", Failed: "failed"}
	for s, name := range want {
		if s.String() != name {
			t.Errorf("%d: %q, want %q", s, s.String(), name)
		}
	}
	if r := (&Checker{}).Check(context.Background(), netip.AddrPort{}); r.Err == nil {
		t.Error("the zero address was accepted")
	}
}
