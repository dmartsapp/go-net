package speed

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Server answers speed tests. Its zero value is ready to use, with the
// limits [DefaultMaxDuration], [DefaultMaxStreams] and [DefaultMaxBitrate].
// It runs one test at a time and refuses a client that asks while one runs,
// or asks for more than its limits allow; a refusal tells the client why. A
// client that asks once a test is past its planned end - the results being
// exchanged, the sockets closed - waits for it, up to 2 seconds, instead of
// being refused: a client may start its next test the moment it has the
// last one's results.
//
// It only ever sends to the client of the test it is running: over the TCP
// connections that client opened, or for UDP to the ports its "open"
// datagrams came from, which must be the address of its control connection.
// So a client cannot make it send to anyone else.
type Server struct {
	// MaxDuration is the longest test it accepts. 0 means
	// [DefaultMaxDuration].
	MaxDuration time.Duration

	// MaxStreams is the most streams it accepts in each direction, at most
	// [MaxStreams]. 0 means [DefaultMaxStreams].
	MaxStreams int

	// MaxBitrate is the highest rate it accepts for a paced test, in bits
	// per second in each direction: every UDP test, and a TCP one with a
	// [Client.Bitrate]. 0 means [DefaultMaxBitrate]. A TCP test with no rate
	// is not limited.
	MaxBitrate int64

	// Count is how many tests it runs before Serve returns; refused ones do
	// not count. 0 means until the context ends.
	Count int

	// OnTest, if set, is called after each test, run or refused, from the
	// goroutine that ran it; with Count 0 tests may follow one another
	// before a call returns, but never overlap.
	OnTest func(Report)
}

// Report is one test as the server saw it.
type Report struct {
	// Client is where the test's control connection came from.
	Client netip.AddrPort

	// Start is when it was asked for.
	Start time.Time

	// Result is the test with both directions' numbers: those this server
	// counted, and those the client counted and sent back. nil for a test
	// refused or failed before it started.
	Result *Result

	// Err is why it was refused (wrapping [ErrRefused]) or failed; nil for
	// a test that ran to the end.
	Err error
}

// limits are the Server's limits after defaults.
func (s *Server) limits() (dur time.Duration, streams int, rate int64, err error) {
	dur, streams, rate = s.MaxDuration, s.MaxStreams, s.MaxBitrate
	switch {
	case dur < 0, streams < 0, rate < 0, s.Count < 0:
		return 0, 0, 0, errors.New("MaxDuration, MaxStreams, MaxBitrate and Count must not be negative")
	case streams > MaxStreams:
		return 0, 0, 0, fmt.Errorf("MaxStreams must be at most %d, not %d", MaxStreams, streams)
	}
	if dur == 0 {
		dur = DefaultMaxDuration
	}
	if streams == 0 {
		streams = DefaultMaxStreams
	}
	if rate == 0 {
		rate = DefaultMaxBitrate
	}
	return dur, streams, rate, nil
}

// running is the test in progress, for its data connections to find.
type running struct {
	tok    token
	client netip.Addr
	s      settings
	dir    Direction
	data   chan dataConn
	seen   map[[2]int]bool
	ends   atomic.Int64  // its planned end, in Unix nanoseconds, once it is measuring; 0 before
	done   chan struct{} // closed once the server has let go of it
}

// finishWait is how long a test that arrives while another is past its
// planned end waits for that one to let go, before it is refused.
const finishWait = 2 * time.Second

// wants is whether the test has this direction and stream.
func (r *running) wants(d Direction, stream int) bool {
	return (d == Upload || d == Download) && (r.dir == d || r.dir == Both) && stream >= 1 && stream <= r.s.Streams
}

type dataConn struct {
	conn   net.Conn
	dir    Direction
	stream int
}

// Serve answers tests on ln, a TCP listener, until the context ends or
// Count tests have run, and closes ln when it returns. A UDP test binds a UDP
// socket to ln's own address and port for as long as it runs.
//
// It returns nil when Count tests have run or the context ended, an error
// when the Server's fields are out of range (before accepting anything), and
// net.ErrClosed when ln is closed by someone else. Other errors from Accept -
// running out of file descriptors, above all - are waited out, from 5
// milliseconds up to a second between tries, as net/http's server does.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer func() { _ = ln.Close() }()
	maxDur, maxStreams, maxRate, err := s.limits()
	if err != nil {
		return err
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("speed: Serve needs a TCP listener, not %s", ln.Addr().Network())
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	var (
		mu      sync.Mutex
		current *running
		ran     int
		wg      sync.WaitGroup
	)
	defer wg.Wait()

	// test runs one control connection, and says when Count is reached.
	test := func(conn net.Conn, r *bufio.Reader) {
		defer func() { _ = conn.Close() }()
		rep := Report{Start: time.Now()}
		if ap, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
			rep.Client = ap
		}
		refuse := func(ctl *control, why string) {
			_ = ctl.send(message{Refuse: why})
			rep.Err = fmt.Errorf("%w: %s", ErrRefused, why)
			if s.OnTest != nil {
				s.OnTest(rep)
			}
		}
		ctl := newControl(conn, r)
		v, err := r.ReadByte()
		if err != nil {
			return
		}
		if v != Version {
			refuse(ctl, fmt.Sprintf("this server speaks protocol version %d, not %d", Version, v))
			return
		}
		m, err := ctl.recvWithin(HandshakeTimeout)
		if err != nil || m.Hello == nil {
			return // not a client: nothing to report
		}
		st := *m.Hello
		if err := st.check(); err != nil {
			refuse(ctl, err.Error())
			return
		}
		paced := st.UDP || st.Bitrate > 0
		switch {
		case st.duration() > maxDur:
			refuse(ctl, fmt.Sprintf("a test may last at most %s here, not %s", maxDur, st.duration()))
			return
		case st.Streams > maxStreams:
			refuse(ctl, fmt.Sprintf("at most %d streams in each direction here, not %d", maxStreams, st.Streams))
			return
		case paced && st.Bitrate > maxRate:
			refuse(ctl, fmt.Sprintf("at most %d bits per second in each direction here, not %d", maxRate, st.Bitrate))
			return
		}
		dir, _ := st.direction()
		run := &running{tok: newToken(), client: rep.Client.Addr(), s: st, dir: dir,
			data: make(chan dataConn, 2*st.Streams), seen: map[[2]int]bool{}, done: make(chan struct{})}
		mu.Lock()
		for waited := false; current != nil; waited = true {
			// A test past its planned end is only exchanging results and closing
			// its sockets: wait for it, a little, once. Any other is refused.
			end, letGo := current.ends.Load(), current.done
			if waited || end == 0 || time.Now().UnixNano() < end {
				mu.Unlock()
				refuse(ctl, "another test is running: try again when it ends")
				return
			}
			mu.Unlock()
			wait := time.NewTimer(finishWait)
			select {
			case <-letGo:
			case <-wait.C:
			case <-ctx.Done():
			}
			wait.Stop()
			mu.Lock()
		}
		current = run
		mu.Unlock()
		// Let go of the test once it has run - its sockets closed by then - and
		// before OnTest, which takes as long as the caller's code takes.
		letGo := sync.OnceFunc(func() {
			mu.Lock()
			current = nil
			mu.Unlock()
			close(run.done)
		})
		defer letGo()

		res, err := s.run(ctx, ctl, run, tcpAddr)
		letGo()
		rep.Result, rep.Err = res, err
		if s.OnTest != nil {
			s.OnTest(rep)
		}
		mu.Lock()
		ran++
		if s.Count > 0 && ran >= s.Count {
			cancel()
		}
		mu.Unlock()
	}

	// data hands a data connection to the test it belongs to.
	data := func(conn net.Conn, r *bufio.Reader) {
		var rest [tokenLen + 3]byte
		if _, err := io.ReadFull(r, rest[:]); err != nil {
			_ = conn.Close()
			return
		}
		var tok token
		copy(tok[:], rest[:tokenLen])
		d, stream := Direction(rest[tokenLen]), int(rest[tokenLen+1])<<8|int(rest[tokenLen+2])
		from, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		mu.Lock()
		run := current
		ok := run != nil && run.tok == tok && sameHost(from.Addr(), run.client) && run.wants(d, stream) &&
			!run.seen[[2]int{int(d), stream}]
		if ok {
			run.seen[[2]int{int(d), stream}] = true
		}
		mu.Unlock()
		if !ok || r.Buffered() > 0 {
			_ = conn.Close()
			return
		}
		_ = conn.SetDeadline(time.Time{})
		select {
		case run.data <- dataConn{conn: conn, dir: d, stream: stream}:
		default:
			_ = conn.Close()
		}
	}

	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Anything else - out of file descriptors above all - passes
			// once connections close: wait and accept again, as net/http
			// does, from 5 ms up to a second.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = conn.SetDeadline(time.Now().Add(HandshakeTimeout))
			r := bufio.NewReader(conn)
			var head [len(magic) + 1]byte
			if _, err := io.ReadFull(r, head[:]); err != nil || string(head[:len(magic)]) != magic {
				_ = conn.Close()
				return
			}
			switch head[len(magic)] {
			case kindControl:
				test(conn, r)
			case kindData:
				data(conn, r)
			default:
				_ = conn.Close()
			}
		}()
	}
}

// run carries an accepted test: the answer, the data paths, the start, and
// the session.
func (s *Server) run(ctx context.Context, ctl *control, run *running, tcpAddr *net.TCPAddr) (*Result, error) {
	ss := &session{ctl: ctl, s: run.s, dir: run.dir, tok: run.tok, isServer: true}
	acc := &accept{Token: run.tok.String()}

	var srvUDP *net.UDPConn
	var learned chan struct{}
	if run.s.UDP {
		var err error
		srvUDP, err = net.ListenUDP("udp", &net.UDPAddr{IP: tcpAddr.IP, Port: tcpAddr.Port, Zone: tcpAddr.Zone})
		if err != nil {
			why := fmt.Sprintf("could not open UDP port %d here: %v", tcpAddr.Port, err)
			_ = ctl.send(message{Refuse: why})
			return nil, fmt.Errorf("%w: %s", ErrRefused, why)
		}
		defer func() { _ = srvUDP.Close() }()
		_ = srvUDP.SetReadBuffer(4 << 20)
		_ = srvUDP.SetWriteBuffer(4 << 20)
		acc.UDPPort = tcpAddr.Port
		ss.srvUDP, ss.addrs = srvUDP, udpAddrs{}
		var meterPtr atomic.Pointer[meter]
		ss.srvRecv = func(m *meter) { meterPtr.Store(m) }
		learned = make(chan struct{})
		go serveUDP(srvUDP, run, ss, &meterPtr, learned)
	}
	if err := ctl.send(message{Accept: acc}); err != nil {
		return nil, err
	}

	// The data paths, within HandshakeTimeout.
	timeout := time.NewTimer(HandshakeTimeout)
	defer timeout.Stop()
	if run.s.UDP {
		select {
		case <-learned:
		case <-timeout.C:
			_ = ctl.send(message{Abort: "the UDP streams did not arrive"})
			return nil, errors.New("the client's UDP streams did not arrive in time")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	} else {
		ss.conns = map[Direction][]net.Conn{}
		for _, d := range run.dir.directions() {
			ss.conns[d] = make([]net.Conn, run.s.Streams)
		}
		defer func() {
			for _, cs := range ss.conns {
				for _, c := range cs {
					if c != nil {
						_ = c.Close()
					}
				}
			}
		}()
		for need := run.s.Streams * len(run.dir.directions()); need > 0; need-- {
			select {
			case dc := <-run.data:
				ss.conns[dc.dir][dc.stream-1] = dc.conn
			case <-timeout.C:
				_ = ctl.send(message{Abort: "the data connections did not arrive"})
				return nil, errors.New("the client's data connections did not arrive in time")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	start := time.Now()
	run.ends.Store(start.Add(run.s.duration()).UnixNano())
	if err := ctl.send(message{Ready: true}); err != nil {
		return nil, err
	}
	return ss.run(ctx, start)
}

// serveUDP reads the test's UDP socket: first the streams' "open"
// datagrams, which must come from the client's address, until every stream
// is known (then learned is closed); then the uploaded datagrams, each only
// from the port its stream opened from. Anything else is dropped.
func serveUDP(c *net.UDPConn, run *running, ss *session, mp *atomic.Pointer[meter], learned chan struct{}) {
	want := run.s.Streams * len(run.dir.directions())
	buf := make([]byte, MaxUDPSize+1)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		now, arrived := time.Now(), fineNow()
		b := buf[:n]
		if n == openDatagramLen && len(ss.addrs) < want {
			if string(b[:tokenLen]) != string(run.tok[:]) || !sameHost(from.Addr(), run.client) {
				continue
			}
			d, stream := Direction(b[tokenLen]), int(b[tokenLen+1])<<8|int(b[tokenLen+2])
			if !run.wants(d, stream) {
				continue
			}
			key := [2]int{int(d), stream}
			if _, known := ss.addrs[key]; !known {
				ss.addrs[key] = from
				if len(ss.addrs) == want {
					close(learned)
				}
			}
			continue
		}
		m := mp.Load()
		if m == nil {
			continue
		}
		h, ok := parseUDP(b, run.tok)
		if !ok || h.dir != Upload || h.stream < 1 || h.stream > run.s.Streams || ss.addrs[[2]int{int(Upload), h.stream}] != from {
			continue
		}
		m.addPacket(h.stream-1, h, n, now, arrived)
	}
}
