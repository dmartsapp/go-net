package udp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// server listens on loopback and answers each datagram with what reply returns
// for it (nil: no answer).
func server(t *testing.T, reply func([]byte) []byte) netip.AddrPort {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := reply(buf[:n]); out != nil {
				_, _ = c.WriteTo(out, from)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func echo(b []byte) []byte { return append([]byte("echo:"), b...) }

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

func TestOpen(t *testing.T) {
	dst := server(t, echo)
	r := (&Prober{Payload: []byte("hello")}).Probe(context.Background(), dst)
	if r.State != Open || string(r.Reply) != "echo:hello" || r.Sent != 5 || r.Err != nil || r.Took <= 0 || !r.Local.IsValid() {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.String(), "open: 5 bytes sent, 10 received") {
		t.Errorf("String() = %q", r.String())
	}
	r = (&Prober{Size: 3}).Probe(context.Background(), dst)
	if string(r.Reply) != "echo:ddd" {
		t.Errorf("filler: %q", r.Reply)
	}
}

func TestClosed(t *testing.T) {
	r := (&Prober{Timeout: time.Second}).Probe(context.Background(), closedPort(t))
	if r.State != Closed || r.Err != nil {
		t.Fatalf("%+v, want %v", r, Closed)
	}
}

// A closed port says so for its own probe only: the next probe, to a port
// that answers, is open (each probe has a socket of its own).
func TestClosedThenOpen(t *testing.T) {
	p := &Prober{Timeout: time.Second}
	if r := p.Probe(context.Background(), closedPort(t)); r.State != Closed {
		t.Fatalf("closed port: %+v", r)
	}
	dst := server(t, func(b []byte) []byte { return b })
	if r := p.Probe(context.Background(), dst); r.State != Open {
		t.Fatalf("open port after a closed one: %+v", r)
	}
}

func TestSilenceIsOpenFiltered(t *testing.T) {
	dst := server(t, func([]byte) []byte { return nil })
	start := time.Now()
	r := (&Prober{Timeout: 200 * time.Millisecond}).Probe(context.Background(), dst)
	if r.State != OpenFiltered || r.Err != nil || time.Since(start) > 2*time.Second {
		t.Fatalf("%+v after %v", r, time.Since(start))
	}
	if r.String() != dst.String()+" open|filtered after "+strings.TrimPrefix(r.String(), dst.String()+" open|filtered after ") {
		t.Errorf("String() = %q", r.String())
	}
}

func TestRun(t *testing.T) {
	open, closed := server(t, echo), closedPort(t)
	var seen []Result
	p := &Prober{Count: 3, Interval: 20 * time.Millisecond, Timeout: time.Second, OnResult: func(r Result) { seen = append(seen, r) }}
	results, err := p.Run(context.Background(), open, closed, open)
	if err != nil || len(results) != 6 || len(seen) != 6 {
		t.Fatalf("Run = %d results, %v", len(results), err)
	}
	s := Summarize(results)
	if s.Probes != 6 || s.Open != 3 || s.Closed+s.OpenFiltered != 3 || s.Failed != 0 || s.Min <= 0 {
		t.Errorf("stats %+v", s)
	}
	if !strings.HasPrefix(s.String(), "6 probes, 3 open, ") {
		t.Errorf("String() = %q", s.String())
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	silent := server(t, func([]byte) []byte { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	results, err := (&Prober{Interval: 50 * time.Millisecond, Timeout: 10 * time.Second}).Run(ctx, silent)
	if !errors.Is(err, context.Canceled) || len(results) != 0 || time.Since(start) > time.Second {
		t.Fatalf("Run = %v, %v after %v; want nothing (every probe was still waiting)", results, err, time.Since(start))
	}
}

func TestSource(t *testing.T) {
	dst := server(t, echo)
	boom := errors.New("no such interface")
	p := &Prober{Source: func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, boom }}
	if r := p.Probe(context.Background(), dst); r.State != Failed || !errors.Is(r.Err, boom) {
		t.Errorf("%+v", r)
	}
	p.Source = func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil }
	if r := p.Probe(context.Background(), dst); r.State != Open || r.Local.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("%+v", r)
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	ok := netip.MustParseAddrPort("127.0.0.1:9")
	for name, c := range map[string]struct {
		p    Prober
		dsts []netip.AddrPort
	}{
		"no destination": {Prober{}, nil},
		"zero":           {Prober{}, []netip.AddrPort{{}}},
		"negative count": {Prober{Count: -1}, []netip.AddrPort{ok}},
		"negative size":  {Prober{Size: -1}, []netip.AddrPort{ok}},
		"oversize":       {Prober{Size: MaxPayload + 1}, []netip.AddrPort{ok}},
		"big payload":    {Prober{Payload: make([]byte, MaxPayload+1)}, []netip.AddrPort{ok}},
	} {
		if results, err := c.p.Run(context.Background(), c.dsts...); err == nil || results != nil {
			t.Errorf("%s: Run = %v, %v", name, results, err)
		}
	}
}

func TestParseHex(t *testing.T) {
	for _, in := range []string{"00010203ff", "00 01 02 03 FF", "00:01:02:03:ff"} {
		if b, err := ParseHex(in); err != nil || string(b) != "\x00\x01\x02\x03\xff" {
			t.Errorf("ParseHex(%q) = %x, %v", in, b, err)
		}
	}
	for _, bad := range []string{"", " : ", "0x00", "abc", "zz"} {
		if _, err := ParseHex(bad); err == nil {
			t.Errorf("ParseHex(%q) accepted", bad)
		}
	}
}

func TestStateNames(t *testing.T) {
	for s, want := range map[State]string{Open: "open", Closed: "closed", OpenFiltered: "open|filtered", Failed: "failed"} {
		if s.String() != want {
			t.Errorf("%d = %q", s, s.String())
		}
	}
}

// TestRunFromEnd checks that with FromEnd a run makes one probe at a time and
// waits Interval after each one ends: every probe here takes 60ms (its
// Source sleeps), and Interval is shorter than that, so starts timed from
// start to start would overlap.
func TestRunFromEnd(t *testing.T) {
	open, closed := server(t, echo), closedPort(t)
	const slow, interval = 60 * time.Millisecond, 20 * time.Millisecond
	var mu sync.Mutex
	var calls []time.Time
	var inFlight, most int
	source := func(netip.Addr) (netip.Addr, error) {
		mu.Lock()
		calls = append(calls, time.Now())
		inFlight++
		most = max(most, inFlight)
		mu.Unlock()
		time.Sleep(slow)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return netip.Addr{}, nil
	}
	p := &Prober{Count: 2, Interval: interval, FromEnd: true, Timeout: time.Second, Source: source}
	results, err := p.Run(context.Background(), open, closed)
	if err != nil || len(results) != 4 {
		t.Fatalf("Run = %d results, %v", len(results), err)
	}
	if most != 1 {
		t.Errorf("%d probes at once, want 1", most)
	}
	for i := 1; i < len(calls); i++ {
		if gap := calls[i].Sub(calls[i-1]); gap < slow+interval {
			t.Errorf("probe %d started %v after the one before, want at least %v (its time plus Interval)", i+1, gap, slow+interval)
		}
	}
}
