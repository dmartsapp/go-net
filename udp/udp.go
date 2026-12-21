// Package udp probes UDP ports: it sends a datagram and reports whether
// anything came back, what, and how long it took. It is what shint's udp
// command does.
//
// UDP has no handshake, so a probe can only tell three things apart, as a UDP
// port scanner does: a reply came back (Open); the host said nothing listens,
// with an ICMP "port unreachable" (Closed); or nothing came back in time
// (OpenFiltered) - the usual case for a service that ignores input it does not
// understand, and the same as a firewall dropping the datagram.
//
//	p := &udp.Prober{Count: 3, Payload: query, OnResult: func(r udp.Result) { fmt.Println(r) }}
//	results, err := p.Run(ctx, netip.MustParseAddrPort("192.0.2.53:53"))
//	fmt.Println(udp.Summarize(results))
//
// A Prober takes addresses. Look names up first (go-net's dns module, or any
// other way), so that each address of a name is probed on its own.
package udp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/dmartsapp/go-net/udp/internal/clock"
)

// Defaults for a Prober's zero fields, and the largest payload.
const (
	// DefaultTimeout (5 seconds) is how long a probe waits for a reply when
	// [Prober.Timeout] is zero. A probe that times out is [OpenFiltered].
	DefaultTimeout = 5 * time.Second

	// DefaultInterval (1 second) is the time between Run's probes when
	// [Prober.Interval] is zero.
	DefaultInterval = time.Second

	// DefaultMaxInFlight (256) is how many of Run's probes may wait for a
	// reply at once when [Prober.MaxInFlight] is zero; each holds a socket.
	DefaultMaxInFlight = 256

	// MaxPayload (65507 bytes) is the most one datagram carries: 65535, the
	// largest IPv4 datagram, less the 20-byte IPv4 header and the 8-byte UDP
	// header. A payload over the path MTU (1472 bytes on 1500-byte Ethernet)
	// is fragmented on the way.
	MaxPayload = 65507
)

// Prober holds the settings for probing ports. Its zero value is ready to use:
// it sends an empty datagram, once a second ([DefaultInterval]) until the
// context ends, and waits up to 5 seconds ([DefaultTimeout]) for each reply.
// Neither Probe nor Run changes it, so several goroutines can use one Prober
// at the same time.
//
// Many services answer only a datagram they understand (a DNS query, an NTP
// request, ...), so set Payload to one for an answer, and Open, to mean
// something.
//
// Run checks the fields before it sends anything and returns an error for a
// negative Count, Timeout, Jitter or MaxInFlight, a Payload longer than
// [MaxPayload], or (with no Payload) a Size outside 0 to MaxPayload. Probe
// does not: it treats a Timeout that is not positive as DefaultTimeout, and
// fails the probe for a Payload that is too long.
type Prober struct {
	// Payload is sent, as it is, in every probe; at most MaxPayload bytes.
	// [ParseHex] reads one written as hex. When it is nil, Size bytes of
	// filler are sent instead.
	Payload []byte

	// Size is the number of filler bytes (the letter 'd') sent when Payload
	// is nil: 0 to MaxPayload. 0 sends an empty datagram.
	Size int

	// Count is how many probes Run sends to each destination. 0 means until
	// the context ends.
	Count int

	// Interval is the time from one of Run's probes to the next: probes start
	// on time, one after another, whether or not earlier ones have finished.
	// Zero means DefaultInterval; negative means no wait.
	Interval time.Duration

	// FromEnd measures Interval from the end of one probe to the start of the
	// next instead of from start to start: Run makes one probe at a time,
	// waits for it to finish, then waits Interval (and Jitter) before the
	// next. MaxInFlight does not apply. False: probes start on time and may
	// overlap.
	FromEnd bool

	// Jitter adds a random wait of up to this much to every interval.
	Jitter time.Duration

	// Timeout is how long each probe waits for a reply. Zero means
	// DefaultTimeout.
	Timeout time.Duration

	// MaxInFlight is how many of Run's probes may wait for a reply at once.
	// Zero means DefaultMaxInFlight.
	MaxInFlight int

	// Source picks the local address to send to each destination from (see
	// go-net's iface module). nil, or a zero netip.Addr, leaves the choice to
	// the system. When Source returns an error, the probe fails with it.
	Source func(dst netip.Addr) (netip.Addr, error)

	// OnResult, if set, is called with each of Run's probes as soon as it
	// finishes, in the order they finish, on the goroutine that called Run.
	OnResult func(Result)
}

// State is what a probe found.
type State int

const (
	// Open: a reply came back.
	Open State = iota
	// Closed: the host answered with an ICMP "port unreachable": nothing
	// listens. Windows does not report it, so there a closed port shows as
	// OpenFiltered.
	Closed
	// OpenFiltered: nothing came back in time. Many UDP services do not answer
	// input they do not understand, so this cannot be told from a firewall
	// dropping the datagram.
	OpenFiltered
	// Failed: the probe could not be made (Result.Err says why).
	Failed
)

// String is the state's name, as nmap writes it: "open", "closed",
// "open|filtered" or "failed".
func (s State) String() string {
	switch s {
	case Open:
		return "open"
	case Closed:
		return "closed"
	case OpenFiltered:
		return "open|filtered"
	}
	return "failed"
}

// Result is the outcome of one probe.
type Result struct {
	Addr  netip.AddrPort // where the datagram went
	Seq   int            // which probe to Addr this was, from 1 (Probe: 1)
	Local netip.AddrPort // where it was sent from
	State State
	Sent  int           // bytes sent
	Reply []byte        // what came back, when State is Open
	Start time.Time     // when the probe began
	Took  time.Duration // until the reply, the refusal, the timeout or the failure
	Err   error         // why the probe failed, when State is Failed
}

// String formats r on one line, with the time in milliseconds:
//
//	192.0.2.53:53 open: 29 bytes sent, 45 received in 12.345ms
//	192.0.2.53:9 closed after 0.512ms
//	192.0.2.53:161 open|filtered after 5000.123ms
//	192.0.2.53:53 failed after 0.010ms: <the error>
func (r Result) String() string {
	took := fmt.Sprintf("%.3fms", float64(r.Took)/float64(time.Millisecond))
	switch r.State {
	case Open:
		return fmt.Sprintf("%s open: %d bytes sent, %d received in %s", r.Addr, r.Sent, len(r.Reply), took)
	case Failed:
		return fmt.Sprintf("%s failed after %s: %v", r.Addr, took, r.Err)
	}
	return fmt.Sprintf("%s %s after %s", r.Addr, r.State, took)
}

func (p *Prober) payload() []byte {
	if p.Payload != nil {
		return p.Payload
	}
	return bytes.Repeat([]byte{'d'}, max(p.Size, 0))
}

// Probe sends one datagram to dst and waits for a reply. It needs no
// privilege. An IPv4-mapped IPv6 address is probed as IPv4.
//
// The socket is connected to dst, so only a datagram from dst's address and
// port counts as a reply (a server that answers from another address is not
// seen), and the first one is kept in [Result.Reply]. An ICMP "port
// unreachable" for the datagram makes the probe [Closed].
//
// Probe never returns an error of its own: every outcome is in the [Result]'s
// State, and Err says why for [Failed]. [Prober.Timeout] limits the wait; ctx
// ends the probe early, and it then fails with ctx's error, since nothing is
// known about the port. A zero dst address, a Payload longer than
// [MaxPayload] or an error from [Prober.Source] fails the probe.
func (p *Prober) Probe(ctx context.Context, dst netip.AddrPort) Result {
	return p.probe(ctx, dst, p.payload())
}

func (p *Prober) probe(ctx context.Context, dst netip.AddrPort, payload []byte) (r Result) {
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	r = Result{Addr: dst, Seq: 1, State: Failed, Start: time.Now()}
	start := clock.Now()
	defer func() { r.Took = clock.Since(start) }()
	if !dst.Addr().IsValid() {
		r.Err = errors.New("udp: no address to probe")
		return r
	}
	if len(payload) > MaxPayload {
		r.Err = fmt.Errorf("udp: a payload of %d bytes is more than one datagram carries (%d)", len(payload), MaxPayload)
		return r
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	var d net.Dialer
	if p.Source != nil {
		src, err := p.Source(dst.Addr())
		switch {
		case err != nil:
			r.Err = err
			return r
		case src.IsValid():
			d.LocalAddr = &net.UDPAddr{IP: src.Unmap().AsSlice(), Zone: src.Zone()}
		}
	}
	network := "udp6"
	if dst.Addr().Is4() {
		network = "udp4"
	}
	conn, err := d.DialContext(ctx, network, dst.String())
	if err != nil {
		r.Err = err
		return r
	}
	defer func() { _ = conn.Close() }()
	reportUnreachable(conn)
	if a, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		local := a.AddrPort()
		r.Local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) }) // ends the wait at once
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	n, err := conn.Write(payload)
	r.Sent = n
	if err != nil {
		r.Err = err
		return r
	}
	buf := make([]byte, 65535)
	n, err = conn.Read(buf)
	var ne net.Error
	switch {
	case err == nil:
		r.State, r.Reply = Open, buf[:n:n]
	case ctx.Err() != nil:
		r.Err = ctx.Err() // cut off, not a timeout: nothing is known about the port
	case errors.As(err, &ne) && ne.Timeout():
		r.State = OpenFiltered
	case isRefused(err):
		r.State = Closed
	default:
		r.Err = err
	}
	return r
}

// Run sends Count probes to each destination, and returns every probe's Result
// in the order they finished. Probes go round the destinations in turn (the
// first to each, then the second to each, ...), one starting every Interval,
// the first at once (with FromEnd, one at a time, each starting Interval after
// the previous one finished).
//
// When ctx ends first, Run stops sending, abandons the probes still waiting,
// and returns at once with those that had finished and ctx's error; the
// abandoned ones are left out.
//
// Any other error means nothing was sent: a field is out of range (see
// [Prober]), dsts is empty, or one of them is the zero netip.AddrPort.
// Destinations given more than once are probed once, and an IPv4-mapped IPv6
// address counts as its IPv4 address.
//
// With a Count, Run returns once every probe has finished, with a nil error
// whatever the probes found: len(results) is Count times the number of
// distinct destinations.
func (p *Prober) Run(ctx context.Context, dsts ...netip.AddrPort) ([]Result, error) {
	switch {
	case p.Count < 0:
		return nil, fmt.Errorf("udp: Count %d is negative", p.Count)
	case p.Timeout < 0 || p.Jitter < 0 || p.MaxInFlight < 0:
		return nil, errors.New("udp: Timeout, Jitter and MaxInFlight must not be negative")
	case p.Payload == nil && (p.Size < 0 || p.Size > MaxPayload):
		return nil, fmt.Errorf("udp: Size %d is outside 0 to %d", p.Size, MaxPayload)
	case len(p.Payload) > MaxPayload:
		return nil, fmt.Errorf("udp: a payload of %d bytes is more than one datagram carries (%d)", len(p.Payload), MaxPayload)
	}
	dsts, err := distinct(dsts)
	if err != nil {
		return nil, err
	}
	payload := p.payload()
	interval := p.Interval
	if interval == 0 {
		interval = DefaultInterval
	}
	limit := p.MaxInFlight
	if limit <= 0 {
		limit = DefaultMaxInFlight
	}

	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		r         Result
		abandoned bool // cut off when ctx ended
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
		if p.OnResult != nil {
			p.OnResult(o.r)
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
	for seq := 1; p.Count == 0 || seq <= p.Count; seq++ {
		for _, dst := range dsts {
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
				r := p.probe(probeCtx, dst, payload)
				r.Seq = seq
				cut := r.State == Failed && probeCtx.Err() != nil
				finished <- outcome{r, cut}
			}(dst, seq)
			if p.FromEnd { // one at a time: the wait starts when this one ends
				select {
				case <-ctx.Done():
					return stop()
				case o := <-finished:
					collect(o)
				}
				next = time.Now().Add(p.wait(interval))
				continue
			}
			if next = next.Add(p.wait(interval)); next.Before(time.Now()) {
				next = time.Now()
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

// distinct returns dsts without repeats, IPv4-mapped IPv6 addresses as IPv4.
func distinct(dsts []netip.AddrPort) ([]netip.AddrPort, error) {
	if len(dsts) == 0 {
		return nil, errors.New("udp: no destination to probe")
	}
	out := make([]netip.AddrPort, 0, len(dsts))
	seen := make(map[netip.AddrPort]bool, len(dsts))
	for _, d := range dsts {
		if !d.Addr().IsValid() {
			return nil, errors.New("udp: the zero netip.AddrPort is not a destination")
		}
		d = netip.AddrPortFrom(d.Addr().Unmap(), d.Port())
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

// wait is the time from one probe to the next: interval (none when negative)
// and a random part of up to Jitter.
func (p *Prober) wait(interval time.Duration) time.Duration {
	d := max(interval, 0)
	if p.Jitter > 0 {
		d += rand.N(p.Jitter) //nolint:gosec // G404: jitter for a wait, not a secret
	}
	return d
}
