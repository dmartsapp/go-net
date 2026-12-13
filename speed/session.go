package speed

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

// endGrace is how long after the test's duration either side waits for the
// last data and the other side's numbers before it gives up.
const endGrace = 10 * time.Second

// udpDrain is how long a UDP receiver waits, once the sender has said how
// many datagrams it sent, for those still on the way.
const udpDrain = time.Second

// session is one side of a test once its data paths are open: the client's
// or the server's. The client sends Upload and receives Download; the
// server the other way round.
type session struct {
	ctl      *control
	s        settings
	dir      Direction
	tok      token
	isServer bool

	// TCP: the data connections, by direction, stream 1 at index 0.
	conns map[Direction][]net.Conn

	// UDP, on the client: a connected socket per direction and stream.
	udpConns map[Direction][]*net.UDPConn
	// UDP, on the server: its socket, and where each stream comes from.
	srvUDP  *net.UDPConn
	addrs   udpAddrs
	srvRecv func(m *meter) // hands the server's UDP reader the meter

	// local is the client's source address; zero for the system's choice.
	local netip.Addr

	// onInterval gets the intervals this side measures, and on the client
	// those the server sends for Upload.
	onInterval func(Interval)

	// ready is closed when the test starts (the client's UDP opens stop).
	ready      chan struct{}
	readyOnce  sync.Once
	closeReady sync.Once
}

// started closes ready.
func (ss *session) started() {
	ss.readyCh()
	ss.closeReady.Do(func() { close(ss.ready) })
}

func (ss *session) sends() Direction {
	if ss.isServer {
		return Download
	}
	return Upload
}

func (ss *session) receives() Direction {
	if ss.isServer {
		return Upload
	}
	return Download
}

func (ss *session) has(d Direction) bool { return ss.dir == d || ss.dir == Both }

// run carries the test from its start to both sides' totals.
func (ss *session) run(ctx context.Context, start time.Time) (*Result, error) {
	res := ss.s.result(ss.dir)
	deadline := start.Add(ss.s.duration())
	hard := deadline.Add(endGrace)
	ctx, cancel := context.WithDeadline(ctx, hard)
	defer cancel()
	_ = ss.ctl.conn.SetDeadline(hard)

	var (
		mu         sync.Mutex
		peerSent   *sent
		peerResult *Flow
		peerErr    error
		sentCh     = make(chan struct{})
		resultCh   = make(chan struct{})
		closedCh   = make(chan struct{})
	)

	// The control connection: the other side's intervals, what it sent,
	// its totals.
	go func() {
		defer close(closedCh)
		for {
			m, err := ss.ctl.recv()
			if err != nil {
				mu.Lock()
				if peerErr == nil {
					peerErr = err
				}
				mu.Unlock()
				return
			}
			switch {
			case m.Interval != nil:
				if !ss.isServer && ss.onInterval != nil {
					ss.onInterval(*m.Interval)
				}
			case m.Sent != nil:
				mu.Lock()
				if peerSent == nil {
					peerSent = m.Sent
					close(sentCh)
				}
				mu.Unlock()
			case m.Result != nil:
				mu.Lock()
				if peerResult == nil {
					peerResult = m.Result
					close(resultCh)
				}
				mu.Unlock()
			case m.Abort != "":
				mu.Lock()
				peerErr = fmt.Errorf("the other side stopped the test: %s", m.Abort)
				mu.Unlock()
				return
			}
		}
	}()

	var work sync.WaitGroup

	// Sending.
	if ss.has(ss.sends()) {
		work.Add(1)
		go func() {
			defer work.Done()
			out := ss.send(ctx, start, deadline)
			_ = ss.ctl.send(message{Sent: out})
		}()
	}

	// Receiving.
	var flow *Flow
	if ss.has(ss.receives()) {
		work.Add(1)
		go func() {
			defer work.Done()
			report := func(iv Interval) {
				if ss.onInterval != nil {
					ss.onInterval(iv)
				}
				if ss.isServer {
					_ = ss.ctl.send(message{Interval: &iv})
				}
			}
			m := newMeter(ss.receives(), ss.s, start, report)
			go m.run(ctx)
			ss.receive(ctx, m, hard, sentCh, closedCh, func() *sent { mu.Lock(); defer mu.Unlock(); return peerSent })
			var packets []int64
			if ps := func() *sent { mu.Lock(); defer mu.Unlock(); return peerSent }(); ps != nil {
				packets = ps.Packets
			}
			f := m.finish(packets)
			if ps := func() *sent { mu.Lock(); defer mu.Unlock(); return peerSent }(); ps != nil {
				f.SentBytes, f.SentPackets = sum(ps.Bytes), sum(ps.Packets)
			}
			flow = f
			_ = ss.ctl.send(message{Result: f})
		}()
	}
	work.Wait()

	// The other side's totals for what this side sent.
	if ss.has(ss.sends()) {
		select {
		case <-resultCh:
		case <-closedCh:
		case <-ctx.Done():
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if flow != nil {
		ss.put(res, flow)
	}
	if ss.has(ss.receives()) && peerSent == nil {
		// The sender never said what it sent: it went away mid-test.
		if peerErr == nil {
			peerErr = errors.New("it said nothing")
		}
		return res, fmt.Errorf("the other side went away during the test: %w", peerErr)
	}
	if ss.has(ss.sends()) {
		if peerResult == nil {
			if peerErr == nil {
				peerErr = errors.New("the other side sent no result in time")
			}
			return res, fmt.Errorf("the %s result did not arrive: %w", ss.sends(), peerErr)
		}
		ss.put(res, peerResult)
	}
	return res, nil
}

func (ss *session) put(res *Result, f *Flow) {
	if f.Direction == Upload {
		res.Upload = f
	} else {
		res.Download = f
	}
}

func sum(v []int64) (t int64) {
	for _, x := range v {
		t += x
	}
	return t
}

// send runs this side's senders until the deadline.
func (ss *session) send(ctx context.Context, start, deadline time.Time) *sent {
	d := ss.sends()
	out := &sent{Direction: d, Bytes: make([]int64, ss.s.Streams)}
	if ss.s.UDP {
		out.Packets = make([]int64, ss.s.Streams)
	}
	rate := ss.s.Bitrate / int64(ss.s.Streams)
	var wg sync.WaitGroup
	for i := range ss.s.Streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !ss.s.UDP {
				out.Bytes[i] = sendTCP(ctx, ss.conns[d][i], ss.s.Block, rate, start, deadline)
				return
			}
			var to udpSender
			if ss.isServer {
				addr := ss.addrs[[2]int{int(d), i + 1}]
				to = func(b []byte) error { _, err := ss.srvUDP.WriteToUDPAddrPort(b, addr); return err }
			} else {
				c := ss.udpConns[d][i]
				to = func(b []byte) error { _, err := c.Write(b); return err }
			}
			out.Bytes[i], out.Packets[i] = sendUDP(ctx, to, ss.tok, d, i+1, ss.s.Block, rate, start, deadline)
		}()
	}
	wg.Wait()
	return out
}

// receive counts what arrives until the flow is over: every TCP stream
// ended, or for UDP the sender's count arrived and its datagrams with it
// (or udpDrain passed).
func (ss *session) receive(ctx context.Context, m *meter, hard time.Time, sentCh, closedCh <-chan struct{}, peerSent func() *sent) {
	d := ss.receives()
	if !ss.s.UDP {
		var wg sync.WaitGroup
		for i, c := range ss.conns[d] {
			wg.Add(1)
			go func() { defer wg.Done(); receiveTCP(c, m, i, hard) }()
		}
		wg.Wait()
		// The sender says what it sent just after its streams end.
		select {
		case <-sentCh:
		case <-closedCh:
		case <-ctx.Done():
		}
		return
	}
	if ss.isServer {
		ss.srvRecv(m)
	} else {
		for i, c := range ss.udpConns[d] {
			go readUDP(c, ss.tok, d, i, m, hard)
		}
	}
	select {
	case <-sentCh:
	case <-closedCh:
		return
	case <-ctx.Done():
		return
	}
	want := sum(peerSent().Packets)
	drain := time.Now().Add(udpDrain)
	for time.Now().Before(drain) {
		m.mu.Lock()
		var got int64
		for _, s := range m.st {
			got += s.packets
		}
		m.mu.Unlock()
		if got >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// readUDP counts the datagrams of one of the client's streams.
func readUDP(c *net.UDPConn, t token, d Direction, stream int, m *meter, hard time.Time) {
	_ = c.SetReadDeadline(hard)
	buf := make([]byte, MaxUDPSize+1)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		now, arrived := time.Now(), fineNow()
		h, ok := parseUDP(buf[:n], t)
		if !ok || h.dir != d || h.stream != stream+1 {
			continue
		}
		m.addPacket(stream, h, n, now, arrived)
	}
}

// sameHost is whether two addresses are the same machine's, an IPv4-mapped
// IPv6 address being the IPv4 one.
func sameHost(a, b netip.Addr) bool {
	return a.Unmap().WithZone("") == b.Unmap().WithZone("")
}
