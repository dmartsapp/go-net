package telnet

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

func TestRun(t *testing.T) {
	open := listen(t, "tcp4", "127.0.0.1:0")
	closed := closedPort(t)
	var seen []Result
	c := &Checker{Count: 3, Interval: 30 * time.Millisecond, Timeout: 2 * time.Second, OnResult: func(r Result) { seen = append(seen, r) }}
	start := time.Now()
	results, err := c.Run(context.Background(), open, closed, open)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 5*30*time.Millisecond || took > 2*time.Second {
		t.Errorf("6 attempts 30ms apart took %v", took)
	}
	if len(results) != 6 || len(seen) != 6 {
		t.Fatalf("got %d results, OnResult saw %d; want 6 each (the repeated destination counts once)", len(results), len(seen))
	}
	seqs := map[netip.AddrPort][]int{}
	for i, r := range results {
		if seen[i] != r {
			t.Errorf("OnResult %d = %v, Run returned %v", i, seen[i], r)
		}
		if (r.Addr == open) != (r.Err == nil) {
			t.Errorf("result %v", r)
		}
		seqs[r.Addr] = append(seqs[r.Addr], r.Seq)
	}
	for dst, s := range seqs {
		if len(s) != 3 {
			t.Errorf("%s: attempts %v, want 3", dst, s)
		}
	}
	stats := Summarize(results)
	if stats.Attempts != 6 || stats.Open != 3 || stats.Failed() != 3 || stats.Min <= 0 || stats.Max < stats.Min {
		t.Errorf("stats %+v", stats)
	}
}

func TestRunLimitsAttemptsInFlight(t *testing.T) {
	// TEST-NET-1 never answers, so every attempt waits out its timeout: with
	// one at a time, 3 attempts take 3 timeouts even with no interval.
	c := &Checker{Count: 3, Interval: -1, Timeout: 150 * time.Millisecond, MaxInFlight: 1}
	start := time.Now()
	results, err := c.Run(context.Background(), netip.MustParseAddrPort("192.0.2.1:443"))
	took := time.Since(start)
	if err != nil || len(results) != 3 {
		t.Fatalf("Run = %d results, %v", len(results), err)
	}
	if results[0].State() == Unreachable {
		t.Skip("TEST-NET-1 is unreachable here, so attempts do not wait")
	}
	if took < 3*150*time.Millisecond {
		t.Errorf("3 attempts, one at a time, took %v", took)
	}
	c.MaxInFlight = 0
	start = time.Now()
	_, _ = c.Run(context.Background(), netip.MustParseAddrPort("192.0.2.1:443"))
	if took := time.Since(start); took > 2*150*time.Millisecond+200*time.Millisecond {
		t.Errorf("3 attempts at once took %v", took)
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	open := listen(t, "tcp4", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(250*time.Millisecond, cancel)
	c := &Checker{Interval: 50 * time.Millisecond, Timeout: 5 * time.Second} // Count 0: until cancelled
	start := time.Now()
	results, err := c.Run(ctx, open, netip.MustParseAddrPort("192.0.2.1:443"))
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	opened := 0
	for _, r := range results {
		if r.Addr.Addr().String() == "192.0.2.1" && r.State() == Failed {
			t.Errorf("an attempt cut off by the cancel was reported: %v", r)
		}
		if r.Err == nil {
			opened++
		}
	}
	if opened < 2 {
		t.Errorf("only %d attempts opened before the cancel: %v", opened, results)
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	ok := netip.MustParseAddrPort("127.0.0.1:1")
	for name, c := range map[string]struct {
		c    Checker
		dsts []netip.AddrPort
	}{
		"no destination":   {Checker{}, nil},
		"zero destination": {Checker{}, []netip.AddrPort{{}}},
		"negative count":   {Checker{Count: -1}, []netip.AddrPort{ok}},
		"negative timeout": {Checker{Timeout: -1}, []netip.AddrPort{ok}},
		"negative jitter":  {Checker{Jitter: -1}, []netip.AddrPort{ok}},
		"negative limit":   {Checker{MaxInFlight: -1}, []netip.AddrPort{ok}},
	} {
		if results, err := c.c.Run(context.Background(), c.dsts...); err == nil || results != nil {
			t.Errorf("%s: Run = %v, %v", name, results, err)
		}
	}
}

func TestSummarize(t *testing.T) {
	ms := time.Millisecond
	s := Summarize([]Result{{Took: 10 * ms}, {Took: 30 * ms}, {Err: errors.New("refused")}, {Took: 20 * ms}})
	if s.Attempts != 4 || s.Open != 3 || s.Min != 10*ms || s.Avg != 20*ms || s.Max != 30*ms {
		t.Errorf("got %+v", s)
	}
	if got, want := s.String(), "4 attempts, 3 open, 1 failed, connect min/avg/max/stddev 10.000/20.000/30.000/8.165 ms"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := Summarize(nil).String(); got != "0 attempts, 0 open, 0 failed" {
		t.Errorf("empty: %q", got)
	}
}

// TestRunFromEnd checks that with FromEnd a run makes one attempt at a time and
// waits Interval after each one ends: every attempt here takes 60ms (its
// Source sleeps), and Interval is shorter than that, so starts timed from
// start to start would overlap.
func TestRunFromEnd(t *testing.T) {
	open := listen(t, "tcp4", "127.0.0.1:0")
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
	c := &Checker{Count: 2, Interval: interval, FromEnd: true, Timeout: 2 * time.Second, Source: source}
	results, err := c.Run(context.Background(), open, open, closedPort(t))
	if err != nil || len(results) != 4 {
		t.Fatalf("Run = %d results, %v", len(results), err)
	}
	if most != 1 {
		t.Errorf("%d attempts at once, want 1", most)
	}
	for i := 1; i < len(calls); i++ {
		if gap := calls[i].Sub(calls[i-1]); gap < slow+interval {
			t.Errorf("attempt %d started %v after the one before, want at least %v (its time plus Interval)", i+1, gap, slow+interval)
		}
	}
}
