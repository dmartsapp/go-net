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

// Client holds a test's settings. Its zero value is ready to use: one TCP
// stream, uploading (this machine sends) for 10 seconds ([DefaultDuration]),
// as fast as TCP goes, reported every second ([DefaultInterval]). Run does not
// change it, so one Client can run several tests, one after another or at the
// same time (to different servers: a server runs one test at a time).
//
// Run checks the fields first and returns an error, sending nothing, for a
// negative duration, interval, omit, bitrate or block size, Streams over
// [MaxStreams], an interval under [MinInterval], an Omit not shorter than
// the duration, a UDP test with no Bitrate, or a BlockSize out of range
// ([MaxTCPBlock] for TCP; [MinUDPSize] to [MaxUDPSize] for UDP).
type Client struct {
	// Direction is which way the data goes: [Upload] (the default),
	// [Download] or [Both].
	Direction Direction

	// Streams is how many streams run at once in each direction: TCP
	// connections, or UDP flows with a socket each. 0 means 1. One TCP
	// stream often cannot fill a long, fast path; several can.
	Streams int

	// Duration is how long the data is sent. 0 means [DefaultDuration].
	// The server may refuse a test longer than its [Server.MaxDuration].
	Duration time.Duration

	// Interval is how often the receiver reports what arrived. 0 means
	// [DefaultInterval]; at least [MinInterval].
	Interval time.Duration

	// Omit leaves this much at the start out of the totals: TCP's slow start
	// ramps up then. Its intervals are still reported, marked Omitted.
	Omit time.Duration

	// UDP sends datagrams instead of TCP streams. It needs a Bitrate.
	UDP bool

	// Bitrate paces the sending to this many bits per second in each
	// direction, shared evenly by the streams. Required for UDP; for TCP, 0
	// sends as fast as TCP goes. The server may refuse a rate over its
	// [Server.MaxBitrate]. A machine that cannot send that fast sends what
	// it can: [Flow.SentBytes] says how much went out, so a rate short of
	// Bitrate with no loss is the sender's limit, not the path's.
	Bitrate int64

	// BlockSize is the size of each write to a TCP stream, or each UDP
	// datagram's payload. 0 means [DefaultTCPBlock] for TCP and
	// [DefaultUDPSize] for UDP.
	BlockSize int

	// Source picks the local address to connect from (see go-net's iface
	// module): the control connection, the data connections and the UDP
	// sockets all use it. nil, or a zero netip.Addr, leaves the choice to
	// the system. When Source returns an error, Run fails with it before
	// connecting.
	Source func(dst netip.Addr) (netip.Addr, error)

	// OnInterval, if set, is called with each interval as the receiver
	// counts it - the server, for Upload; this side, for Download - in order
	// for each direction. With Both, the two directions' calls interleave.
	// Calls never overlap, but they come from goroutines Run starts, not the
	// one that called it.
	OnInterval func(Interval)
}

// settings are the test the Client asks for, after defaults.
func (c *Client) settings() (settings, error) {
	s := settings{Version: Version, UDP: c.UDP, Direction: c.Direction.String(), Streams: c.Streams,
		Duration: c.Duration.Milliseconds(), Interval: c.Interval.Milliseconds(), Omit: c.Omit.Milliseconds(),
		Bitrate: c.Bitrate, Block: c.BlockSize}
	switch {
	case c.Streams < 0, c.Duration < 0, c.Interval < 0, c.Omit < 0, c.Bitrate < 0, c.BlockSize < 0:
		return s, errors.New("streams, duration, interval, omit, bitrate and block size must not be negative")
	}
	if s.Streams == 0 {
		s.Streams = 1
	}
	if c.Duration == 0 {
		s.Duration = DefaultDuration.Milliseconds()
	}
	if c.Interval == 0 {
		s.Interval = DefaultInterval.Milliseconds()
	}
	if s.Block == 0 {
		s.Block = DefaultTCPBlock
		if s.UDP {
			s.Block = DefaultUDPSize
		}
	}
	return s, s.check()
}

// Run runs one test against the server at addr and returns both sides'
// numbers. It connects from whatever address the system picks for addr, and
// opens one more TCP connection per stream and direction (or, for UDP, a
// socket per stream and direction, sending to the same port).
//
// The error wraps [ErrRefused] when the server said no, with its reason.
// A test that failed after it started returns the error and the Result as
// far as it got: what was measured on this side, with the server's numbers
// missing.
func (c *Client) Run(ctx context.Context, addr netip.AddrPort) (*Result, error) {
	s, err := c.settings()
	if err != nil {
		return nil, err
	}
	dir, _ := s.direction()
	d := net.Dialer{Timeout: HandshakeTimeout}
	var local netip.Addr
	if c.Source != nil {
		if local, err = c.Source(addr.Addr()); err != nil {
			return nil, err
		}
		if local.IsValid() {
			d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
		}
	}
	conn, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	ctl := newControl(conn, nil)
	_ = conn.SetDeadline(time.Now().Add(HandshakeTimeout))
	if _, err := conn.Write(controlPreamble()); err != nil {
		return nil, err
	}
	if err := ctl.send(message{Hello: &s}); err != nil {
		return nil, err
	}
	m, err := ctl.recv()
	if err != nil {
		return nil, fmt.Errorf("no answer from the server: %w", err)
	}
	if m.Refuse != "" {
		return nil, fmt.Errorf("%w: %s", ErrRefused, m.Refuse)
	}
	if m.Accept == nil {
		return nil, errors.New("the server answered with something else than yes or no")
	}
	tok, err := parseToken(m.Accept.Token)
	if err != nil {
		return nil, fmt.Errorf("the server's answer: %w", err)
	}

	ss := &session{ctl: ctl, s: s, dir: dir, tok: tok, local: local}
	if c.OnInterval != nil {
		var mu sync.Mutex
		ss.onInterval = func(i Interval) { mu.Lock(); defer mu.Unlock(); c.OnInterval(i) }
	}
	if s.UDP {
		err = ss.openUDP(ctx, addr.Addr(), m.Accept.UDPPort)
	} else {
		err = ss.openTCP(ctx, &d, addr)
	}
	defer ss.closeAll()
	if err != nil {
		_ = ctl.send(message{Abort: err.Error()})
		return nil, err
	}
	if m, err = ctl.recv(); err != nil || !m.Ready {
		if err == nil {
			err = errors.New("the server did not say it was ready")
		}
		return nil, fmt.Errorf("waiting for the server to start: %w", err)
	}
	ss.started()
	_ = conn.SetDeadline(time.Time{})
	return ss.run(ctx, time.Now())
}

// openTCP opens the data connections, each introduced by its preamble.
func (ss *session) openTCP(ctx context.Context, d *net.Dialer, addr netip.AddrPort) error {
	ss.conns = map[Direction][]net.Conn{}
	for _, dir := range ss.dir.directions() {
		for i := range ss.s.Streams {
			c, err := d.DialContext(ctx, "tcp", addr.String())
			if err != nil {
				return fmt.Errorf("data connection %d: %w", i+1, err)
			}
			ss.conns[dir] = append(ss.conns[dir], c)
			_ = c.SetWriteDeadline(time.Now().Add(HandshakeTimeout))
			if _, err := c.Write(dataPreamble(ss.tok, dir, i+1)); err != nil {
				return fmt.Errorf("data connection %d: %w", i+1, err)
			}
			_ = c.SetWriteDeadline(time.Time{})
		}
	}
	return nil
}

// openUDP opens a socket per stream and direction and sends from each an
// "open" datagram (the token, direction and stream) every 50 ms until the
// server says it is ready, so the server learns where each stream comes
// from: the ready itself is read by Run.
func (ss *session) openUDP(ctx context.Context, host netip.Addr, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("the server gave no UDP port (%d)", port)
	}
	ss.udpConns = map[Direction][]*net.UDPConn{}
	var opens [][]byte
	var socks []*net.UDPConn
	for _, dir := range ss.dir.directions() {
		for i := range ss.s.Streams {
			var laddr *net.UDPAddr
			if ss.local.IsValid() {
				laddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ss.local, 0))
			}
			c, err := net.DialUDP("udp", laddr, net.UDPAddrFromAddrPort(netip.AddrPortFrom(host, uint16(port))))
			if err != nil {
				return fmt.Errorf("UDP stream %d: %w", i+1, err)
			}
			_ = c.SetReadBuffer(4 << 20)
			_ = c.SetWriteBuffer(4 << 20)
			ss.udpConns[dir] = append(ss.udpConns[dir], c)
			socks = append(socks, c)
			opens = append(opens, openDatagram(ss.tok, dir, i+1))
		}
	}
	go func() {
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		end := time.Now().Add(HandshakeTimeout)
		for time.Now().Before(end) {
			for i, c := range socks {
				_, _ = c.Write(opens[i])
			}
			select {
			case <-ctx.Done():
				return
			case <-ss.readyCh():
				return
			case <-t.C:
			}
		}
	}()
	return nil
}

// readyCh is closed once the test starts; the UDP opens stop then.
func (ss *session) readyCh() <-chan struct{} {
	ss.readyOnce.Do(func() { ss.ready = make(chan struct{}) })
	return ss.ready
}

func (ss *session) closeAll() {
	ss.started()
	for _, cs := range ss.conns {
		for _, c := range cs {
			_ = c.Close()
		}
	}
	for _, cs := range ss.udpConns {
		for _, c := range cs {
			_ = c.Close()
		}
	}
}

// openDatagram is a UDP stream's introduction: the whole token, the
// direction and the stream.
func openDatagram(t token, d Direction, stream int) []byte {
	b := append(append([]byte(nil), t[:]...), byte(d)) //nolint:gosec // G115: a Direction, 0 to 2
	return append(b, byte(stream>>8), byte(stream))    //nolint:gosec // G115: a stream, 1 to MaxStreams, as two bytes
}

const openDatagramLen = tokenLen + 1 + 2
