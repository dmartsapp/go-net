// Package telnet checks whether TCP ports accept connections, as "telnet host
// port" shows, how long the connection took, and when it fails, why. It is what
// shint's telnet command does.
//
// Check makes one attempt; Run makes Count attempts to each destination, one
// every Interval, and returns every attempt's Result:
//
//	c := &telnet.Checker{Count: 3, Timeout: 3 * time.Second, OnResult: func(r telnet.Result) { fmt.Println(r) }}
//	results, err := c.Run(ctx, netip.MustParseAddrPort("192.0.2.10:443"))
//	fmt.Println(telnet.Summarize(results))
//
// A Checker takes addresses. Look names up first (go-net's dns module, or any
// other way), so that each address of a name is checked on its own.
package telnet

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/dmartsapp/go-net/telnet/internal/clock"
)

// Defaults for a Checker's zero fields.
const (
	// DefaultTimeout (5 seconds) is how long an attempt waits for the
	// connection to open when [Checker.Timeout] is zero. An attempt that
	// times out is [Filtered].
	DefaultTimeout = 5 * time.Second

	// DefaultInterval (1 second) is the time between Run's attempts when
	// [Checker.Interval] is zero.
	DefaultInterval = time.Second

	// DefaultMaxInFlight (256) is how many of Run's attempts may wait for a
	// connection at once when [Checker.MaxInFlight] is zero: well under the
	// usual limit of 1024 open files.
	DefaultMaxInFlight = 256
)

// Checker holds the settings for checking ports. Its zero value is ready to
// use: Run tries each destination once a second ([DefaultInterval]) until the
// context ends, each attempt waiting up to 5 seconds ([DefaultTimeout]).
// Neither Check nor Run changes it, so several goroutines can use one Checker
// at the same time.
//
// Run checks the fields before it starts and returns an error for a negative
// Count, Timeout, Jitter or MaxInFlight. Check does not: it treats a Timeout
// that is not positive as DefaultTimeout and uses only Timeout and Source.
type Checker struct {
	// Count is how many attempts Run makes to each destination. 0 means until
	// the context ends.
	Count int

	// Interval is the time from one attempt to the next in Run: attempts start
	// on time, one after another, whether or not earlier ones have finished.
	// Zero means DefaultInterval; negative means no wait.
	Interval time.Duration

	// FromEnd measures Interval from the end of one attempt to the start of the
	// next instead of from start to start: Run makes one attempt at a time,
	// waits for it to finish, then waits Interval (and Jitter) before the
	// next. MaxInFlight does not apply. False: attempts start on time and may
	// overlap.
	FromEnd bool

	// Jitter adds a random wait of up to this much to every interval, so that
	// attempts do not arrive on a regular beat.
	Jitter time.Duration

	// Timeout is how long each attempt waits for the connection to open. Zero
	// means DefaultTimeout.
	Timeout time.Duration

	// MaxInFlight is how many of Run's attempts may be waiting for a connection
	// at once; when that many are, the next one starts as soon as one finishes.
	// Zero means DefaultMaxInFlight. Keep it well under the process's limit of
	// open files.
	MaxInFlight int

	// Source picks the local address to connect to each destination from (see
	// go-net's iface module). nil, or a zero netip.Addr, leaves the choice to
	// the system. When Source returns an error, the attempt fails with it and
	// nothing is sent.
	Source func(dst netip.Addr) (netip.Addr, error)

	// OnResult, if set, is called with each of Run's attempts as soon as it
	// finishes, in the order they finish, on the goroutine that called Run. A
	// slow OnResult holds up the attempts that follow.
	OnResult func(Result)
}

// Result is the outcome of one attempt.
type Result struct {
	Addr  netip.AddrPort // where the connection went
	Seq   int            // which attempt to Addr this was, from 1 (Check: 1)
	Local netip.AddrPort // where it left from; the zero value when it did not open
	Start time.Time      // when the attempt began
	Took  time.Duration  // until the connection opened, or the attempt failed
	Err   error          // nil when the port accepted the connection
}

// Check makes one attempt: it opens a TCP connection to dst (the three-way
// handshake, nothing sent over it) and closes it straight away. It needs no
// privilege. An IPv4-mapped IPv6 address is connected to as IPv4.
//
// Check never returns an error of its own: every outcome is in the [Result],
// whose [Result.State] sorts it into open, closed, filtered, unreachable or
// failed. [Checker.Timeout] limits the attempt; ctx ends it early, and its
// error is then the Result's. A zero dst address fails the attempt, as does
// an error from [Checker.Source].
func (c *Checker) Check(ctx context.Context, dst netip.AddrPort) Result {
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	r := Result{Addr: dst, Seq: 1, Start: time.Now()}
	if !dst.Addr().IsValid() {
		r.Err = errors.New("telnet: no address to connect to")
		return r
	}
	d := net.Dialer{Timeout: c.Timeout}
	if d.Timeout <= 0 {
		d.Timeout = DefaultTimeout
	}
	if c.Source != nil {
		src, err := c.Source(dst.Addr())
		switch {
		case err != nil:
			r.Err = err
			return r
		case src.IsValid():
			d.LocalAddr = &net.TCPAddr{IP: src.Unmap().AsSlice(), Zone: src.Zone()}
		}
	}
	network := "tcp6"
	if dst.Addr().Is4() {
		network = "tcp4"
	}
	start := clock.Now()
	conn, err := d.DialContext(ctx, network, dst.String())
	r.Took = clock.Since(start)
	if err != nil {
		r.Err = err
		return r
	}
	if a, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		local := a.AddrPort()
		r.Local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	}
	_ = conn.Close()
	return r
}

// Run makes Count attempts to each destination, and returns every attempt's
// Result in the order they finished. Attempts go round the destinations in
// turn (the first attempt to each, then the second to each, ...), one starting
// every Interval, the first at once (with FromEnd, one at a time, each
// starting Interval after the previous one finished).
//
// When ctx ends first, Run stops starting attempts, abandons the ones still
// waiting, and returns at once with those that had finished and ctx's error;
// the abandoned attempts are left out, as they neither succeeded nor failed.
// Any other error means nothing was attempted: a field is out of range (see
// [Checker]), dsts is empty, or one of them is the zero netip.AddrPort.
// Destinations given more than once are checked once, and an IPv4-mapped IPv6
// address counts as its IPv4 address.
//
// With a Count, Run returns once every attempt has finished, with a nil error
// whatever the attempts found: len(results) is Count times the number of
// distinct destinations.
func (c *Checker) Run(ctx context.Context, dsts ...netip.AddrPort) ([]Result, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	dsts, err := distinct(dsts)
	if err != nil {
		return nil, err
	}
	interval := c.Interval
	if interval == 0 {
		interval = DefaultInterval
	}
	limit := c.MaxInFlight
	if limit <= 0 {
		limit = DefaultMaxInFlight
	}

	// Attempts run on goroutines of their own; their results come back here,
	// so that results and OnResult are handled on Run's goroutine only.
	attemptCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		r         Result
		abandoned bool // cut off when ctx ended: it neither succeeded nor failed
	}
	finished := make(chan outcome, limit)
	running := 0
	var results []Result
	collect := func(o outcome) {
		running--
		if o.abandoned {
			return
		}
		results = append(results, o.r)
		if c.OnResult != nil {
			c.OnResult(o.r)
		}
	}
	stop := func() ([]Result, error) {
		cancel()
		for running > 0 {
			collect(<-finished)
		}
		return results, ctx.Err()
	}

	next := time.Now()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	for seq := 1; c.Count == 0 || seq <= c.Count; seq++ {
		for _, dst := range dsts {
			// Wait for this attempt's start time, then for room to run it,
			// collecting what finishes meanwhile.
			for wait := time.Until(next); wait > 0; wait = time.Until(next) {
				timer.Reset(wait)
				select {
				case <-ctx.Done():
					return stop()
				case o := <-finished:
					collect(o)
				case <-timer.C:
				}
			}
			for running == limit {
				select {
				case <-ctx.Done():
					return stop()
				case o := <-finished:
					collect(o)
				}
			}
			if ctx.Err() != nil {
				return stop()
			}
			running++
			go func(dst netip.AddrPort, seq int) {
				r := c.Check(attemptCtx, dst)
				r.Seq = seq
				cut := attemptCtx.Err() != nil && (errors.Is(r.Err, context.Canceled) || errors.Is(r.Err, context.DeadlineExceeded))
				finished <- outcome{r, cut}
			}(dst, seq)
			if c.FromEnd { // one at a time: the wait starts when this one ends
				select {
				case <-ctx.Done():
					return stop()
				case o := <-finished:
					collect(o)
				}
				next = time.Now().Add(c.wait(interval))
				continue
			}
			if next = next.Add(c.wait(interval)); next.Before(time.Now()) {
				next = time.Now() // fell behind (a slow OnResult): carry on from now, no burst
			}
		}
	}
	for running > 0 {
		select {
		case <-ctx.Done():
			return stop()
		case o := <-finished:
			collect(o)
		}
	}
	return results, nil
}

func (c *Checker) wait(interval time.Duration) time.Duration {
	d := max(interval, 0)
	if c.Jitter > 0 {
		d += rand.N(c.Jitter) //nolint:gosec // G404: jitter for a wait, not a secret
	}
	return d
}

func (c *Checker) check() error {
	switch {
	case c.Count < 0:
		return fmt.Errorf("telnet: Count %d is negative", c.Count)
	case c.Timeout < 0:
		return fmt.Errorf("telnet: Timeout %v is negative", c.Timeout)
	case c.Jitter < 0:
		return fmt.Errorf("telnet: Jitter %v is negative", c.Jitter)
	case c.MaxInFlight < 0:
		return fmt.Errorf("telnet: MaxInFlight %d is negative", c.MaxInFlight)
	}
	return nil
}

// distinct returns dsts without repeats, IPv4-mapped IPv6 addresses as IPv4.
func distinct(dsts []netip.AddrPort) ([]netip.AddrPort, error) {
	if len(dsts) == 0 {
		return nil, errors.New("telnet: no destination to check")
	}
	out := make([]netip.AddrPort, 0, len(dsts))
	seen := make(map[netip.AddrPort]bool, len(dsts))
	for _, d := range dsts {
		if !d.Addr().IsValid() {
			return nil, errors.New("telnet: the zero netip.AddrPort is not a destination")
		}
		d = netip.AddrPortFrom(d.Addr().Unmap(), d.Port())
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

// String formats r on one line, with the time in milliseconds:
//
//	192.0.2.10:443 open in 12.345ms
//	192.0.2.10:25 closed after 0.512ms: dial tcp4 192.0.2.10:25: connect: connection refused
func (r Result) String() string {
	took := fmt.Sprintf("%.3fms", float64(r.Took)/float64(time.Millisecond))
	if r.Err == nil {
		return fmt.Sprintf("%s open in %s", r.Addr, took)
	}
	return fmt.Sprintf("%s %s after %s: %v", r.Addr, r.State(), took, r.Err)
}

// State is what an attempt found, in nmap's terms.
type State int

const (
	// Open: the connection opened; something listens on the port.
	Open State = iota
	// Closed: the host refused the connection; it is up, and nothing listens.
	Closed
	// Filtered: nothing came back in time. A firewall drops the connection, or
	// the host is down.
	Filtered
	// Unreachable: the system or a router said there is no way to the host
	// (no route, or no answer to the neighbour lookup on the local network).
	Unreachable
	// Failed: anything else, such as an ended context, a Source error, or a
	// system that cannot use the address family.
	Failed
)

// String is the state's name in lower case: "open", "closed", "filtered",
// "unreachable" or "failed".
func (s State) String() string {
	switch s {
	case Open:
		return "open"
	case Closed:
		return "closed"
	case Filtered:
		return "filtered"
	case Unreachable:
		return "unreachable"
	}
	return "failed"
}

// State says what the attempt found, from Err: nil is [Open]; "connection
// refused" is [Closed]; "no route to host" or "network unreachable" is
// [Unreachable]; a timeout (Checker.Timeout, or a ctx deadline) is
// [Filtered]; anything else, a cancelled ctx included, is [Failed]. It reads
// the system's own error numbers, so it works the same on Windows.
func (r Result) State() State {
	var ne net.Error
	switch {
	case r.Err == nil:
		return Open
	case isErrno(r.Err, refused):
		return Closed
	case isErrno(r.Err, unreachable):
		return Unreachable
	case errors.Is(r.Err, context.Canceled):
		return Failed
	case errors.As(r.Err, &ne) && ne.Timeout():
		return Filtered
	}
	return Failed
}
