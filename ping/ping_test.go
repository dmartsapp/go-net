package ping

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	loopback4 = netip.MustParseAddr("127.0.0.1")
	loopback6 = netip.MustParseAddr("::1")
	// testNet1 is TEST-NET-1 (RFC 5737): routed nowhere, so nobody answers.
	testNet1 = netip.MustParseAddr("192.0.2.1")
)

// runOrSkip runs p and skips the test when this machine gives no ICMP socket
// for the addresses (a Linux user outside ping_group_range, a BSD, a system
// without IPv6).
func runOrSkip(t *testing.T, p *Pinger, addrs ...netip.Addr) []Reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	replies, err := p.Run(ctx, addrs...)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, r := range replies {
		var se *SocketError
		if errors.As(r.Err, &se) {
			t.Skipf("no ICMP socket here: %v", se)
		}
	}
	return replies
}

func checkLoopback(t *testing.T, addr netip.Addr) {
	p := &Pinger{Count: 3, Interval: 20 * time.Millisecond, Timeout: 2 * time.Second, Size: 56}
	replies := runOrSkip(t, p, addr)
	if len(replies) != 3 {
		t.Fatalf("got %d replies, want 3: %v", len(replies), replies)
	}
	for i, r := range replies {
		if r.Err != nil {
			t.Fatalf("request %d: %v", i+1, r.Err)
		}
		if r.Seq != i+1 || r.Addr != addr || r.From != addr || r.Size != 56 {
			t.Errorf("reply %d = %+v, want Seq %d, Addr and From %s, Size 56", i, r, i+1, addr)
		}
		if r.RTT <= 0 || r.RTT > 2*time.Second {
			t.Errorf("reply %d: RTT %v out of range", i, r.RTT)
		}
		if runtime.GOOS != "windows" && r.TTL <= 0 {
			t.Errorf("reply %d: TTL %d, want the reply's TTL", i, r.TTL)
		}
	}
}

func TestLoopbackIPv4(t *testing.T) { checkLoopback(t, loopback4) }
func TestLoopbackIPv6(t *testing.T) { checkLoopback(t, loopback6) }

func TestOnReplyReportsEachRequestInOrder(t *testing.T) {
	var seen []Reply
	p := &Pinger{Count: 2, Interval: 10 * time.Millisecond, OnReply: func(r Reply) { seen = append(seen, r) }}
	replies := runOrSkip(t, p, loopback4, loopback6)
	if len(seen) != len(replies) || len(replies) != 4 {
		t.Fatalf("OnReply saw %d, Run returned %d, want 4 each", len(seen), len(replies))
	}
	for i := range replies {
		if seen[i] != replies[i] {
			t.Errorf("OnReply %d = %v, Run returned %v", i, seen[i], replies[i])
		}
	}
}

func TestCancelReturnsWhatFinished(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Pinger{Interval: 50 * time.Millisecond} // Count 0: until cancelled
	time.AfterFunc(320*time.Millisecond, cancel)
	start := time.Now()
	replies, err := p.Run(ctx, loopback4)
	took := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	for _, r := range replies {
		var se *SocketError
		if errors.As(r.Err, &se) {
			t.Skipf("no ICMP socket here: %v", se)
		}
		if r.Err != nil {
			t.Errorf("request %d: %v", r.Seq, r.Err)
		}
	}
	if len(replies) < 4 {
		t.Errorf("got %d replies in %v, want at least 4", len(replies), took)
	}
	if took > time.Second {
		t.Errorf("Run took %v to return after the cancel at 320ms", took)
	}
}

func TestCancelledBeforeStartSendsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	replies, err := (&Pinger{Count: 1}).Run(ctx, loopback4)
	if !errors.Is(err, context.Canceled) || len(replies) != 0 {
		t.Fatalf("Run = %v, %v; want no replies and context.Canceled", replies, err)
	}
}

func TestUnansweredRequestEnds(t *testing.T) {
	p := &Pinger{Count: 2, Interval: 50 * time.Millisecond, Timeout: 300 * time.Millisecond}
	start := time.Now()
	replies := runOrSkip(t, p, testNet1)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %v, want about 350ms", took)
	}
	if len(replies) != 2 {
		t.Fatalf("got %d replies, want 2", len(replies))
	}
	for _, r := range replies {
		if r.Err == nil {
			t.Fatalf("%s answered: %v", testNet1, r)
		}
		// Usually ErrNoReply; a network may also say it is unreachable, or
		// refuse to send at all.
		t.Logf("%v", r)
	}
}

// The reply to one request must never be taken as the reply to another: not
// in one run (same sequence number, other address) and not between runs at
// the same time (where raw and macOS sockets see each other's replies).
func TestRepliesAreNotAdopted(t *testing.T) {
	p := &Pinger{Count: 3, Interval: 20 * time.Millisecond, Timeout: 300 * time.Millisecond}
	var wg sync.WaitGroup
	var victim []Reply
	wg.Add(1)
	go func() {
		defer wg.Done()
		victim, _ = p.Run(context.Background(), testNet1)
	}()
	both := runOrSkip(t, p, loopback4, testNet1)
	wg.Wait()
	for _, r := range append(both, victim...) {
		if r.Addr == testNet1 && r.Err == nil {
			t.Fatalf("%s was reported answering: %v", testNet1, r)
		}
		if r.Addr == loopback4 && r.Err != nil {
			t.Errorf("loopback: %v", r)
		}
	}
}

func TestDuplicateAddressesArePingedOnce(t *testing.T) {
	replies := runOrSkip(t, &Pinger{Count: 1}, loopback4, loopback4, netip.MustParseAddr("::ffff:127.0.0.1"))
	if len(replies) != 1 {
		t.Fatalf("got %d replies, want 1: %v", len(replies), replies)
	}
}

func TestSource(t *testing.T) {
	from := func(a netip.Addr) func(netip.Addr) (netip.Addr, error) {
		return func(netip.Addr) (netip.Addr, error) { return a, nil }
	}

	t.Run("bound", func(t *testing.T) {
		replies := runOrSkip(t, &Pinger{Count: 1, Source: from(loopback4)}, loopback4)
		if replies[0].Err != nil {
			t.Fatal(replies[0].Err)
		}
	})

	t.Run("not an address of this machine", func(t *testing.T) {
		replies, err := (&Pinger{Count: 1, Source: from(netip.MustParseAddr("192.0.2.55"))}).Run(context.Background(), loopback4)
		var se *SocketError
		if err != nil || len(replies) != 1 || !errors.As(replies[0].Err, &se) {
			t.Fatalf("Run = %v, %v; want one reply with a *SocketError", replies, err)
		}
	})

	t.Run("other family", func(t *testing.T) {
		replies, _ := (&Pinger{Count: 1, Source: from(loopback6)}).Run(context.Background(), loopback4)
		if len(replies) != 1 || replies[0].Err == nil || !strings.Contains(replies[0].Err.Error(), "not an IPv4 address") {
			t.Fatalf("got %v, want the family mismatch", replies)
		}
	})

	t.Run("error", func(t *testing.T) {
		boom := errors.New("no such interface")
		p := &Pinger{Count: 2, Interval: -1, Source: func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, boom }}
		replies, err := p.Run(context.Background(), loopback4)
		if err != nil || len(replies) != 2 || !errors.Is(replies[0].Err, boom) || !errors.Is(replies[1].Err, boom) || replies[1].Seq != 2 {
			t.Fatalf("Run = %v, %v; want two replies with Source's error", replies, err)
		}
	})
}

func TestRunRejectsBadInput(t *testing.T) {
	cases := map[string]struct {
		p     Pinger
		addrs []netip.Addr
	}{
		"no address":       {Pinger{}, nil},
		"zero address":     {Pinger{}, []netip.Addr{{}}},
		"negative count":   {Pinger{Count: -1}, []netip.Addr{loopback4}},
		"negative size":    {Pinger{Size: -1}, []netip.Addr{loopback4}},
		"oversize":         {Pinger{Size: MaxSize + 1}, []netip.Addr{loopback4}},
		"negative timeout": {Pinger{Timeout: -time.Second}, []netip.Addr{loopback4}},
		"negative jitter":  {Pinger{Jitter: -time.Second}, []netip.Addr{loopback4}},
		"hop limit 256":    {Pinger{HopLimit: 256}, []netip.Addr{loopback4}},
	}
	for name, c := range cases {
		if replies, err := c.p.Run(context.Background(), c.addrs...); err == nil || replies != nil {
			t.Errorf("%s: Run = %v, %v; want an error and nothing sent", name, replies, err)
		}
	}
}

func TestReplyString(t *testing.T) {
	ok := Reply{Addr: loopback4, Seq: 2, Size: 56, TTL: 64, RTT: 1234567 * time.Nanosecond}
	if got, want := ok.String(), "127.0.0.1 seq=2 bytes=56 ttl=64 time=1.235ms"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	lost := Reply{Addr: loopback4, Seq: 3, Err: ErrNoReply}
	if got, want := lost.String(), "127.0.0.1 seq=3: no reply"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A flood (negative Interval) goes as fast as replies come back, and must not
// lose any: the run loop used to send round after round while its readers sat
// blocked on a full events channel, so the socket's receive buffer overflowed
// and Linux loopback lost a third of 2000 requests.
func TestFloodLosesNothing(t *testing.T) {
	if runtime.GOOS == "freebsd" {
		// FreeBSD limits the echo replies it sends (net.inet.icmp.icmplim, 200 a
		// second; its log says "Limiting ICMPv6 echo reply output"), even to itself.
		t.Skip("FreeBSD limits ICMP echo replies to a few hundred a second, even on loopback")
	}
	// A caller printing each line: 20 µs of work. Not a sleep, which lasts a
	// whole clock tick (10 ms or more) on OpenBSD and NetBSD.
	slow := func(Reply) {
		for start := time.Now(); time.Since(start) < 20*time.Microsecond; {
			runtime.Gosched()
		}
	}
	for _, addr := range []netip.Addr{loopback4, loopback6} {
		if addr.Is6() && runtime.GOOS == "darwin" {
			continue // macOS limits ICMPv6 echo replies to a few hundred a second, even to ::1
		}
		p := &Pinger{Count: 2000, Interval: -1, Timeout: 3 * time.Second, OnReply: slow}
		replies := runOrSkip(t, p, addr)
		if s := Summarize(replies); s.Sent != 2000 || s.Received != 2000 {
			t.Errorf("%s: %d sent, %d received, want 2000 each", addr, s.Sent, s.Received)
		}
	}
}

// A flood still moves on when a round is not answered: at most FloodInterval
// after it, not after Timeout.
func TestFloodDoesNotWaitForTimeouts(t *testing.T) {
	p := &Pinger{Count: 20, Interval: -1, Timeout: time.Second}
	start := time.Now()
	replies := runOrSkip(t, p, testNet1)
	if took := time.Since(start); took > time.Second+20*FloodInterval+500*time.Millisecond {
		t.Errorf("20 unanswered rounds took %v, want about Timeout plus 20 x FloodInterval", took)
	}
	if len(replies) != 20 {
		t.Errorf("got %d replies, want 20", len(replies))
	}
}

// When nothing can be sent, the requests end at once, not one interval apart
// (issue #14).
func TestNothingToSendDoesNotWait(t *testing.T) {
	refuse := func(netip.Addr) (netip.Addr, error) { return loopback6, nil } // the wrong family for loopback4
	for _, interval := range []time.Duration{time.Second, -1} {
		p := &Pinger{Count: 5, Interval: interval, Source: refuse}
		start := time.Now()
		replies, err := p.Run(context.Background(), loopback4)
		if took := time.Since(start); took > 200*time.Millisecond {
			t.Errorf("Interval %v: 5 requests that cannot be sent took %v, want no waiting", interval, took)
		}
		if err != nil || len(replies) != 5 {
			t.Fatalf("Interval %v: Run = %d replies, %v; want 5 replies", interval, len(replies), err)
		}
		for i, r := range replies {
			if r.Err == nil || r.Seq != i+1 {
				t.Errorf("Interval %v: reply %d = %+v, want Seq %d with the error", interval, i, r, i+1)
			}
		}
	}
}

// One address that can be pinged keeps the pacing for all of them.
func TestSomethingToSendKeepsThePace(t *testing.T) {
	src := func(a netip.Addr) (netip.Addr, error) {
		if a == loopback6 {
			return loopback4, nil // the wrong family: this one cannot be sent
		}
		return netip.Addr{}, nil
	}
	p := &Pinger{Count: 3, Interval: 200 * time.Millisecond, Timeout: 2 * time.Second, Source: src}
	start := time.Now()
	replies := runOrSkip(t, p, loopback4, loopback6)
	if took := time.Since(start); took < 400*time.Millisecond {
		t.Errorf("3 rounds 200ms apart took %v, want at least 400ms", took)
	}
	if len(replies) != 6 {
		t.Fatalf("got %d replies, want 6: %v", len(replies), replies)
	}
}
