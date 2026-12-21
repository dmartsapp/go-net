package ping

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/dmartsapp/go-net/ping/internal/clock"
)

// Defaults for a Pinger's zero fields, and the largest payload.
const (
	// DefaultInterval (1 second) is the time between rounds when
	// [Pinger.Interval] is zero, as ping(8)'s default.
	DefaultInterval = time.Second

	// FloodInterval (10 milliseconds) is the longest wait between rounds when
	// [Pinger.Interval] is negative, for requests that are not answered
	// sooner: at most 100 rounds a second.
	FloodInterval = 10 * time.Millisecond

	// DefaultTimeout (1 second) is how long each request waits for its reply
	// when [Pinger.Timeout] is zero.
	DefaultTimeout = time.Second

	// MaxSize (65507 bytes) is the largest [Pinger.Size]: 65535, the largest
	// IPv4 datagram, less the 20-byte IPv4 header and the 8-byte ICMP header.
	// A request larger than the path MTU allows (1472 bytes of payload on
	// 1500-byte Ethernet) is fragmented on the way, and may be dropped where
	// fragments are.
	MaxSize = 65507
)

// Pinger holds the settings for pinging. Its zero value is ready to use: it
// pings until the context ends, once a second ([DefaultInterval]), waits a
// second for each reply ([DefaultTimeout]), and sends no payload (ping(8)
// sends 56 bytes; set Size for that). Run does not change the Pinger, so
// several goroutines can use one Pinger at the same time.
//
// Run checks the fields before it sends anything and returns an error for a
// negative Count, Timeout or Jitter, a Size outside 0 to [MaxSize], or a
// HopLimit outside 0 to 255.
type Pinger struct {
	// Count is how many echo requests to send to each address. 0 means until
	// the context ends.
	Count int

	// Interval is the time from one round of requests to the next, a round
	// being one request to each address. Zero means DefaultInterval. Rounds
	// are sent on time whether or not earlier requests have been answered, as
	// ping(8) does.
	//
	// Negative means flood, as ping -f: each round goes out as soon as every
	// request of the one before has ended, and at most FloodInterval after it,
	// so a fast host is pinged as fast as it answers without overrunning the
	// system's socket buffers (sending thousands at once loses replies that
	// did come back). With Jitter, a negative Interval is a random wait of up
	// to Jitter instead.
	Interval time.Duration

	// Jitter adds a random wait of up to this much to every interval, so that
	// requests do not arrive on a regular beat.
	Jitter time.Duration

	// Timeout is how long each request waits for its reply before it counts as
	// lost (ErrNoReply). Zero means DefaultTimeout.
	Timeout time.Duration

	// Size is the number of payload bytes in each request, after the 8-byte
	// ICMP header (ping(8) sends 56). At most MaxSize.
	Size int

	// HopLimit sets the IPv4 TTL or IPv6 hop limit of the requests; 0 keeps the
	// system's default. A request that runs out of hops comes back as an
	// *ICMPError (time exceeded) from the router where it ran out, on the
	// systems that report it (see the package documentation).
	HopLimit int

	// Source picks the local address to send to each destination from: an
	// address of this machine, of the destination's family (go-net's iface
	// module picks one from an interface). nil, or a zero
	// netip.Addr, leaves the choice to the system. A destination for which
	// Source returns an error is not pinged: each of its requests ends with
	// that error.
	Source func(dst netip.Addr) (netip.Addr, error)

	// Raw makes Run use raw ICMP sockets only, which most systems allow only
	// for root (or, on Linux, CAP_NET_RAW). By default Run tries the
	// unprivileged datagram socket first.
	Raw bool

	// OnReply, if set, is called with each request's outcome as soon as it is
	// known, in the order requests finish, on the goroutine that called Run.
	// A slow OnReply delays the requests that follow.
	OnReply func(Reply)
}

// Reply is the outcome of one echo request.
type Reply struct {
	Addr netip.Addr // where the request went
	Seq  int        // its sequence number: 1 for the first request to each address
	Size int        // payload bytes sent
	Sent time.Time  // when it was sent

	// RTT is the time from sending to the answer: the echo reply, or an ICMP
	// error when Err is an *ICMPError. Zero when nothing came back.
	RTT time.Duration

	// TTL is the IPv4 TTL or IPv6 hop limit the answer arrived with. Zero when
	// nothing came back or the system does not report it.
	TTL int

	// From is who answered: Addr for an echo reply, the router or host that
	// sent an ICMP error. The zero netip.Addr when nothing came back.
	From netip.Addr

	// Err is nil for an echo reply. Otherwise it is ErrNoReply, an *ICMPError,
	// a *SocketError, the error Pinger.Source returned, or the error sending
	// failed with.
	Err error
}

// String formats r on one line, like a line of ping(8):
//
//	192.0.2.1 seq=1 bytes=56 ttl=57 time=12.345ms
//	192.0.2.1 seq=2: no reply
//
// The ttl part is left out when TTL is 0; for a failed request the error
// follows the sequence number.
func (r Reply) String() string {
	if r.Err != nil {
		return fmt.Sprintf("%s seq=%d: %v", r.Addr, r.Seq, r.Err)
	}
	s := fmt.Sprintf("%s seq=%d bytes=%d", r.Addr, r.Seq, r.Size)
	if r.TTL > 0 {
		s += fmt.Sprintf(" ttl=%d", r.TTL)
	}
	return s + fmt.Sprintf(" time=%.3fms", float64(r.RTT)/float64(time.Millisecond))
}

// Run pings every address in addrs, Count times each, and returns every
// request's outcome in the order they finished. IPv4 and IPv6 addresses can
// be mixed; an IPv4-mapped IPv6 address (::ffff:192.0.2.1) is pinged as IPv4,
// and addresses given more than once are pinged once.
//
// With a Count, Run returns once every request has ended: len(replies) is
// Count times the number of distinct addresses, and the error is nil even if
// every request was lost. A failed request is a [Reply] whose Err is set, not
// an error of Run; a family whose socket cannot be opened gives each of its
// requests a [*SocketError] while other families are still pinged. When no
// address can be pinged at all (no socket could be opened, or Source refused
// every one), every request ends at once with its error: Run returns without
// waiting out the intervals between them.
//
// When ctx ends first (always, with Count 0), Run returns at once with the
// requests that had finished and ctx's error (context.Canceled or
// context.DeadlineExceeded); requests still waiting for a reply are left out.
//
// Any other error means nothing was sent: the Pinger's fields are out of
// range (see [Pinger]), addrs is empty, or one of them is the zero
// netip.Addr.
func (p *Pinger) Run(ctx context.Context, addrs ...netip.Addr) ([]Reply, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	dsts, err := distinct(addrs)
	if err != nil {
		return nil, err
	}
	r := &run{
		p:        p,
		interval: p.Interval,
		timeout:  p.Timeout,
		payload:  bytes.Repeat([]byte{'d'}, p.Size),
		events:   make(chan event, 64),
		done:     make(chan struct{}),
		pending:  map[key]*pending{},
		buf:      make([]byte, readBufSize),
	}
	if r.interval == 0 {
		r.interval = DefaultInterval
	}
	if r.timeout == 0 {
		r.timeout = DefaultTimeout
	}
	r.open(dsts)
	defer r.close()
	return r.loop(ctx)
}

func (p *Pinger) check() error {
	switch {
	case p.Count < 0:
		return fmt.Errorf("ping: Count %d is negative", p.Count)
	case p.Size < 0 || p.Size > MaxSize:
		return fmt.Errorf("ping: Size %d is outside 0 to %d", p.Size, MaxSize)
	case p.Timeout < 0:
		return fmt.Errorf("ping: Timeout %v is negative", p.Timeout)
	case p.Jitter < 0:
		return fmt.Errorf("ping: Jitter %v is negative", p.Jitter)
	case p.HopLimit < 0 || p.HopLimit > 255:
		return fmt.Errorf("ping: HopLimit %d is outside 0 to 255", p.HopLimit)
	}
	return nil
}

// distinct returns addrs without repeats, IPv4-mapped IPv6 addresses as IPv4.
func distinct(addrs []netip.Addr) ([]netip.Addr, error) {
	if len(addrs) == 0 {
		return nil, errors.New("ping: no address to ping")
	}
	out := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() {
			return nil, errors.New("ping: the zero netip.Addr is not an address")
		}
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, nil
}

// target is one destination of a run.
type target struct {
	addr netip.Addr
	sock *socket
	err  error // from Pinger.Source: nothing is sent, every request ends with it
}

// pending is a request waiting for its answer.
type pending struct {
	reply    Reply
	sentAt   time.Duration // clock.Now() when sent, for the RTT
	key      key
	deadline time.Time
	done     bool
}

// run is the state of one Pinger.Run. Everything but the readers runs on the
// goroutine that called Run, so only events cross goroutines.
type run struct {
	p        *Pinger
	interval time.Duration
	timeout  time.Duration
	payload  []byte

	targets []target
	socks   []*socket
	events  chan event
	done    chan struct{} // closed when Run returns: readers stop
	readers sync.WaitGroup

	pending map[key]*pending
	queue   []*pending // in the order sent, which is the order of their deadlines
	last    []*pending // the latest round's requests still to be answered, when flooding
	replies []Reply
	buf     []byte // for reading an error queue from the run's own goroutine
}

// open opens the sockets the destinations need, one for each address family
// and source address, and starts a reader on each.
func (r *run) open(dsts []netip.Addr) {
	type sockKey struct {
		v6  bool
		src netip.Addr
	}
	socks := map[sockKey]*socket{}
	for _, a := range dsts {
		t := target{addr: a}
		var src netip.Addr
		if r.p.Source != nil {
			s, err := r.p.Source(a)
			s = s.Unmap()
			switch {
			case err != nil:
				t.err = err
			case s.IsValid() && s.Is4() != a.Is4():
				t.err = fmt.Errorf("source address %s is not an %s address", s, familyOf(a).name)
			default:
				src = s
			}
		}
		if t.err == nil {
			k := sockKey{a.Is6(), src}
			if socks[k] == nil {
				socks[k] = openSocket(familyOf(a), src, r.p.Raw, r.p.HopLimit)
				r.socks = append(r.socks, socks[k])
			}
			t.sock = socks[k]
		}
		r.targets = append(r.targets, t)
	}
	for _, s := range r.socks {
		if s.err == nil {
			r.readers.Add(1)
			go r.read(s)
		}
	}
}

func (r *run) close() {
	close(r.done)
	for _, s := range r.socks {
		s.close()
	}
	r.readers.Wait()
}

// read hands everything that arrives on s to the run, until s is closed.
func (r *run) read(s *socket) {
	defer r.readers.Done()
	buf := make([]byte, readBufSize)
	failures := 0
	for {
		n, ttl, src, err := s.read(buf)
		at := clock.Now()
		if err != nil {
			select {
			case <-r.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// On Linux a failed read is how the socket says an ICMP error is queued.
			queued := s.drainErrors(buf, at)
			if !r.deliver(queued...) {
				return
			}
			failures++
			if len(queued) > 0 {
				failures = 0
			}
			if failures > 100 {
				return // the socket keeps failing: what is still pending times out
			}
			continue
		}
		failures = 0
		if ev, ok := s.parse(buf[:n], src); ok {
			ev.at, ev.ttl = at, ttl
			if !r.deliver(ev) {
				return
			}
		}
	}
}

func (r *run) deliver(evs ...event) bool {
	for _, ev := range evs {
		select {
		case r.events <- ev:
		case <-r.done:
			return false
		}
	}
	return true
}

func (r *run) loop(ctx context.Context) ([]Reply, error) {
	if ctx.Err() == nil && r.p.Count > 0 && r.nothingToSend() {
		// Each request would end at once with the error found when the run
		// was opened; the intervals between them would wait for nothing.
		for round := 1; round <= r.p.Count; round++ {
			r.send(round)
		}
		return r.replies, nil
	}
	sending := true
	round := 0
	next := time.Now()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return r.replies, err
		}
		// Take every reply already read before anything else. Sending first
		// would let a run with no interval outpace its readers: they block on
		// a full events channel, the socket's receive buffer fills, and the
		// system drops replies that did come back.
		for drained := false; !drained; {
			select {
			case ev := <-r.events:
				r.match(ev)
			default:
				drained = true
			}
		}
		now := time.Now()
		r.expire(now)
		if sending && (!now.Before(next) || (round > 0 && r.flooding() && r.answered())) {
			round++
			r.send(round)
			switch {
			case r.p.Count > 0 && round >= r.p.Count:
				sending = false
			case r.flooding():
				next = now.Add(FloodInterval)
			default:
				if next = next.Add(r.wait()); next.Before(now) {
					next = now // fell behind (a slow OnReply): carry on from now, no burst
				}
			}
		}
		if !sending && len(r.queue) == 0 {
			return r.replies, nil
		}
		var wake time.Time
		if sending {
			wake = next
		}
		if len(r.queue) > 0 && (wake.IsZero() || r.queue[0].deadline.Before(wake)) {
			wake = r.queue[0].deadline
		}
		timer.Reset(time.Until(wake))
		select {
		case <-ctx.Done():
			return r.replies, ctx.Err()
		case ev := <-r.events:
			r.match(ev)
		case <-timer.C:
		}
	}
}

// nothingToSend is whether no target can be sent to: each has the error found
// when the run was opened, Source's or its socket's.
func (r *run) nothingToSend() bool {
	for _, t := range r.targets {
		if t.err == nil && t.sock.err == nil {
			return false
		}
	}
	return true
}

// flooding is whether rounds go as fast as they are answered (a negative
// Interval, without Jitter).
func (r *run) flooding() bool { return r.interval < 0 && r.p.Jitter == 0 }

// answered is whether every request of the latest round has ended.
func (r *run) answered() bool {
	for _, pd := range r.last {
		if !pd.done {
			return false
		}
	}
	return true
}

// wait is the time until the next round.
func (r *run) wait() time.Duration {
	d := max(r.interval, 0)
	if r.p.Jitter > 0 {
		d += rand.N(r.p.Jitter) //nolint:gosec // G404: jitter for a wait, not a secret
	}
	return d
}

// send sends request number seq to every destination.
func (r *run) send(seq int) {
	r.last = r.last[:0]
	for _, t := range r.targets {
		rep := Reply{Addr: t.addr, Seq: seq, Size: len(r.payload)}
		if t.err != nil || t.sock.err != nil {
			rep.Sent, rep.Err = time.Now(), t.err
			if rep.Err == nil {
				rep.Err = t.sock.err
			}
			r.finish(rep)
			continue
		}
		msg := t.sock.echo(seq, r.payload)
		rep.Sent = time.Now()
		sentAt := clock.Now()
		err := t.sock.write(msg, t.addr)
		if err != nil && t.sock.errq != nil {
			// On Linux a queued ICMP error makes the next send fail with it:
			// collect the error, then send again.
			for _, ev := range t.sock.drainErrors(r.buf, clock.Now()) {
				r.match(ev)
			}
			rep.Sent, sentAt = time.Now(), clock.Now()
			err = t.sock.write(msg, t.addr)
		}
		if err != nil {
			rep.Err = err
			r.finish(rep)
			continue
		}
		pd := &pending{reply: rep, sentAt: sentAt, key: t.sock.key(t.addr, t.sock.id, seq), deadline: rep.Sent.Add(r.timeout)}
		r.pending[pd.key] = pd
		r.queue = append(r.queue, pd)
		if r.flooding() {
			r.last = append(r.last, pd)
		}
	}
}

// match ends the request ev answers, if it is still waiting.
func (r *run) match(ev event) {
	pd := r.pending[ev.key]
	if pd == nil {
		return // late, a duplicate, or not ours
	}
	delete(r.pending, ev.key)
	pd.done = true
	rep := pd.reply
	rep.RTT = max(ev.at-pd.sentAt, 0)
	rep.TTL = ev.ttl
	rep.From = ev.from
	if ev.icmpErr != nil {
		rep.Err = ev.icmpErr
	}
	r.finish(rep)
}

// expire ends the requests whose time is up, and drops answered ones from the
// front of the queue.
func (r *run) expire(now time.Time) {
	for len(r.queue) > 0 {
		pd := r.queue[0]
		if !pd.done {
			if now.Before(pd.deadline) {
				return
			}
			pd.done = true
			if r.pending[pd.key] == pd {
				delete(r.pending, pd.key)
			}
			rep := pd.reply
			rep.Err = ErrNoReply
			r.finish(rep)
		}
		r.queue[0] = nil
		r.queue = r.queue[1:]
	}
}

func (r *run) finish(rep Reply) {
	r.replies = append(r.replies, rep)
	if r.p.OnReply != nil {
		r.p.OnReply(rep)
	}
}
