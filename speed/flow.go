package speed

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"
)

// ---- the data ----

// poolSize is the random data the senders take their blocks from: large
// enough that no compressor finds a repeat within any window it keeps.
const poolSize = 8 << 20

var (
	poolOnce sync.Once
	pool     []byte
)

// randomPool is poolSize random bytes, and room for the largest block after
// any offset in it.
func randomPool() []byte {
	poolOnce.Do(func() {
		var seed [32]byte
		for i := range seed {
			seed[i] = byte(rand.Uint32()) //nolint:gosec // G404: the seed of filler bytes, not a secret
		}
		pool = make([]byte, poolSize+MaxUDPSize+MaxTCPBlock)
		r := rand.NewChaCha8(seed)
		_, _ = r.Read(pool)
	})
	return pool
}

// nextOffset walks the pool in steps that are not a multiple of any block
// size, so consecutive blocks are never the same bytes.
func nextOffset(off int) int { return (off + 1_048_573) % poolSize }

// ---- pacing ----

// pacer spaces sends so that a stream keeps to a rate: each send is due
// every bytes*8/bitrate. A sender that falls behind - a timer that woke late,
// a busy machine - sends at once until it has caught up, but only so far: a
// longer stall is lost, not made up in one burst.
type pacer struct {
	bitrate float64
	next    time.Time
	// slack is how far behind it may catch up: minSlack, or twice the
	// latest a timer has woken so far, up to maxSlack.
	slack time.Duration
}

// minSlack and maxSlack bound a pacer's slack. Timers on a loaded machine
// (macOS especially) wake a millisecond or more late, and where the clock
// ticks 100 times a second (NetBSD, OpenBSD) up to 10 ms late: with less
// room than that, a sender loses time on every sleep and falls short of its
// rate.
const (
	minSlack = 10 * time.Millisecond
	maxSlack = 100 * time.Millisecond
)

// sendRetry is how long a UDP sender waits before it sends a datagram again
// that the system had no room for.
const sendRetry = 100 * time.Microsecond

func newPacer(bitrate int64, start time.Time) *pacer {
	if bitrate <= 0 {
		return nil
	}
	return &pacer{bitrate: float64(bitrate), next: start, slack: minSlack}
}

// wait sleeps until n more bytes are due, and false when that is after the
// deadline or the context ends.
func (p *pacer) wait(ctx context.Context, n int, deadline time.Time) bool {
	if p == nil {
		return true
	}
	now := time.Now()
	if lag := now.Sub(p.next); lag > p.slack {
		p.next = now.Add(-p.slack)
	}
	at := p.next
	p.next = p.next.Add(time.Duration(float64(n) * 8 / p.bitrate * float64(time.Second)))
	if !at.After(deadline) && at.After(now) {
		t := time.NewTimer(at.Sub(now))
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
		if late := 2 * time.Since(at); late > p.slack {
			p.slack = min(late, maxSlack)
		}
	}
	return !at.After(deadline)
}

// ---- sending ----

// sendTCP writes blocks of random data to conn until the deadline, paced
// to bitrate when it is not 0, and closes it, so the receiver reads the end.
// It returns the bytes written.
func sendTCP(ctx context.Context, conn net.Conn, block int, bitrate int64, start, deadline time.Time) int64 {
	defer func() { _ = conn.Close() }()
	// The loop stops writing at the deadline; the write deadline is only
	// for a receiver that stopped reading. A write cut short by its
	// deadline may have sent more than it reports (Windows reports none of
	// it), and the receiver would count bytes the sender did not.
	_ = conn.SetWriteDeadline(deadline.Add(HandshakeTimeout))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetWriteDeadline(time.Now()) })
	defer stop()
	p, data := newPacer(bitrate, start), randomPool()
	var total int64
	off := int(rand.Uint32()) % poolSize //nolint:gosec // G404: where in the filler to start, not a secret
	for time.Now().Before(deadline) && p.wait(ctx, block, deadline) {
		n, err := conn.Write(data[off : off+block])
		total += int64(n)
		if err != nil {
			break
		}
		off = nextOffset(off)
	}
	return total
}

// udpSender is where a UDP stream's datagrams go: a connected socket (the
// client's) or a socket and an address (the server's).
type udpSender func(b []byte) error

// sendUDP sends datagrams of size bytes on one stream until the deadline,
// paced to bitrate: each with the header that lets the receiver count
// loss, order and jitter. It returns the bytes and datagrams sent.
func sendUDP(ctx context.Context, send udpSender, t token, d Direction, stream, size int, bitrate int64, start, deadline time.Time) (bytes, packets int64) {
	p, data := newPacer(bitrate, start), randomPool()
	buf := make([]byte, size)
	off := int(rand.Uint32()) % poolSize //nolint:gosec // G404: where in the filler to start, not a secret
	startFine := fineAt(start)
	var seq uint64
	for p.wait(ctx, size, deadline) && time.Now().Before(deadline) {
		copy(buf[udpHeaderLen:], data[off:off+size-udpHeaderLen])
		copy(buf[0:8], t[:8])
		binary.BigEndian.PutUint64(buf[8:], seq)
		binary.BigEndian.PutUint64(buf[16:], uint64(fineNow()-startFine)) //nolint:gosec // G115: time since start, not negative
		binary.BigEndian.PutUint16(buf[24:], uint16(stream))              //nolint:gosec // G115: a stream, 1 to MaxStreams
		buf[26] = byte(d)                                                 //nolint:gosec // G115: a Direction, 0 to 2
		// A full queue (ENOBUFS on the BSDs, when the interface's queue is
		// full) is waited out, the datagram kept: skipping it would leave the
		// rate short with no loss to show for it.
		var err error
		for err = send(buf); err != nil && !errors.Is(err, net.ErrClosed) && ctx.Err() == nil && time.Now().Before(deadline); err = send(buf) {
			time.Sleep(sendRetry)
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}
		seq++
		bytes += int64(size)
		packets++
		off = nextOffset(off)
	}
	return bytes, packets
}

// udpHeader is a received datagram's header.
type udpHeader struct {
	seq    uint64
	sentNs int64
	stream int
	dir    Direction
}

// parseUDP reads a datagram's header, and false when it is not one of this
// test's.
func parseUDP(b []byte, t token) (udpHeader, bool) {
	if len(b) < udpHeaderLen || string(b[:8]) != string(t[:8]) {
		return udpHeader{}, false
	}
	return udpHeader{
		seq:    binary.BigEndian.Uint64(b[8:]),
		sentNs: int64(binary.BigEndian.Uint64(b[16:])), //nolint:gosec // G115: the nanoseconds written as their bits; a bad peer spoils only its own jitter
		stream: int(binary.BigEndian.Uint16(b[24:])),
		dir:    Direction(b[26]),
	}, true
}

// ---- receiving ----

// streamState is what has arrived on one stream so far.
type streamState struct {
	bytes, packets, outOfOrder int64
	nextSeq                    uint64 // the highest sequence number seen, plus one
	jitter                     float64
	transit                    int64
	haveTransit                bool
}

// meter counts what arrives in one direction, interval by interval. Data
// is added from any goroutine; run emits the intervals as they end, and
// finish the last one and the totals.
type meter struct {
	dir        Direction
	udp        bool
	interval   time.Duration
	duration   time.Duration
	omit       time.Duration
	start      time.Time
	startFine  int64 // the fine clock at start, for transit times
	onInterval func(Interval)

	emit      sync.Mutex // held while an interval is cut and reported, so they go in order
	mu        sync.Mutex
	st        []streamState // per stream, 0-based
	prev      []streamState // at the end of the last interval
	intervals []Interval
	last      time.Time // when data last arrived
	done      bool
}

func newMeter(dir Direction, s settings, start time.Time, onInterval func(Interval)) *meter {
	return &meter{dir: dir, udp: s.UDP, interval: s.interval(), duration: s.duration(), omit: s.omit(),
		start: start, startFine: fineAt(start), onInterval: onInterval, st: make([]streamState, s.Streams), prev: make([]streamState, s.Streams)}
}

func (m *meter) addBytes(stream, n int) {
	now := time.Now()
	m.mu.Lock()
	m.st[stream].bytes += int64(n)
	m.last = now
	m.mu.Unlock()
}

// addPacket counts a datagram: stream is 0-based.
// now is when it arrived, and arrived the fine clock then (fineNow).
func (m *meter) addPacket(stream int, h udpHeader, n int, now time.Time, arrived int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := &m.st[stream]
	s.bytes += int64(n)
	s.packets++
	if h.seq+1 <= s.nextSeq {
		s.outOfOrder++
	} else {
		s.nextSeq = h.seq + 1
	}
	// RFC 3550, 6.4.1: J += (|D| - J) / 16, with D the change in transit
	// time; the two clocks' offset cancels out.
	transit := arrived - m.startFine - h.sentNs
	if s.haveTransit {
		d := float64(transit - s.transit)
		if d < 0 {
			d = -d
		}
		s.jitter += (d - s.jitter) / 16
	}
	s.transit, s.haveTransit = transit, true
	m.last = now
}

// lastIndex is the number of the last interval: the one finish closes.
func (m *meter) lastIndex() int {
	n := int((m.duration + m.interval - 1) / m.interval)
	return max(n-1, 0)
}

// run emits each interval but the last as it ends, until the context ends
// or finish is called.
func (m *meter) run(ctx context.Context) {
	for i := 0; i < m.lastIndex(); i++ {
		end := m.start.Add(time.Duration(i+1) * m.interval)
		t := time.NewTimer(time.Until(end))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		m.emit.Lock()
		m.mu.Lock()
		if m.done {
			m.mu.Unlock()
			m.emit.Unlock()
			return
		}
		iv := m.cut(i, end.Sub(m.start))
		m.mu.Unlock()
		if m.onInterval != nil {
			m.onInterval(iv)
		}
		m.emit.Unlock()
	}
}

// cut closes interval i at end, with m.mu held.
func (m *meter) cut(i int, end time.Duration) Interval {
	start := time.Duration(i) * m.interval
	iv := Interval{Direction: m.dir, Index: i, Start: start, End: end, Omitted: start < m.omit}
	var jitter time.Duration
	for k := range m.st {
		cur, prev := m.st[k], m.prev[k]
		c := Count{Stream: k + 1, Duration: end - start, Bytes: cur.bytes - prev.bytes}
		if m.udp {
			c.Packets = cur.packets - prev.packets
			c.OutOfOrder = cur.outOfOrder - prev.outOfOrder
			c.Lost = max(int64(cur.nextSeq-prev.nextSeq)-c.Packets, 0) //nolint:gosec // G115: a wrapped difference comes out negative, and max makes it 0
			c.Jitter = time.Duration(cur.jitter)
			jitter += c.Jitter
		}
		iv.Streams = append(iv.Streams, c)
		iv.Sum = add(iv.Sum, c)
		m.prev[k] = cur
	}
	iv.Sum.Stream, iv.Sum.Duration = 0, end-start
	if m.udp && len(m.st) > 0 {
		iv.Sum.Jitter = jitter / time.Duration(len(m.st))
	}
	m.intervals = append(m.intervals, iv)
	return iv
}

// add sums two counts' bytes, datagrams, losses and disorder.
func add(a, b Count) Count {
	a.Bytes += b.Bytes
	a.Packets += b.Packets
	a.Lost += b.Lost
	a.OutOfOrder += b.OutOfOrder
	return a
}

// finish closes the last interval, at the last arrival or the test's
// duration, whichever is later, and adds up the flow. sentPackets, when the
// sender said them, make the last interval's loss and the totals exact:
// datagrams lost at the very end leave no gap to see.
//
// It reports the intervals it closes, after any the ticker reported.
func (m *meter) finish(sentPackets []int64) *Flow {
	m.emit.Lock()
	defer m.emit.Unlock()
	m.mu.Lock()
	m.done = true
	first := len(m.intervals)
	end := max(m.last.Sub(m.start), m.duration)
	for i := len(m.intervals); i <= m.lastIndex(); i++ {
		e := time.Duration(i+1) * m.interval
		if i == m.lastIndex() {
			e = end
		}
		m.cut(i, e)
	}
	last := &m.intervals[len(m.intervals)-1]
	f := &Flow{Direction: m.dir, Intervals: m.intervals}
	var jitter time.Duration
	for k := range m.st {
		c := Count{Stream: k + 1}
		for _, iv := range m.intervals {
			if !iv.Omitted {
				c = add(c, iv.Streams[k])
				c.Duration += iv.Streams[k].Duration
			}
		}
		if m.udp {
			if k < len(sentPackets) && m.omit == 0 {
				// The sender's count settles the end: what never arrived
				// after the last one that did.
				lost := max(sentPackets[k]-m.st[k].packets, 0)
				extra := lost - c.Lost
				if extra > 0 {
					last.Streams[k].Lost += extra
					last.Sum.Lost += extra
				}
				c.Lost = lost
			}
			c.Jitter = time.Duration(m.st[k].jitter)
			jitter += c.Jitter
		}
		f.Streams = append(f.Streams, c)
		f.Sum = add(f.Sum, c)
		f.Sum.Duration = c.Duration
	}
	if m.udp && len(m.st) > 0 {
		f.Sum.Jitter = jitter / time.Duration(len(m.st))
	}
	closed := append([]Interval(nil), m.intervals[first:]...)
	m.mu.Unlock()
	if m.onInterval != nil {
		for _, iv := range closed {
			m.onInterval(iv)
		}
	}
	return f
}

// receiveTCP reads one stream until it ends or the deadline passes.
func receiveTCP(conn net.Conn, m *meter, stream int, deadline time.Time) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, 256<<10)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			m.addBytes(stream, n)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				_ = err // a reset or the deadline: the stream is over either way
			}
			return
		}
	}
}

// udpAddrs are the ends a UDP test's streams were opened from, by direction
// and stream, as the server learned them.
type udpAddrs map[[2]int]netip.AddrPort
