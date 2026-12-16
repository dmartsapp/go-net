package raft

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	hraft "github.com/hashicorp/raft"
)

// One port carries everything. After TLS, a connection's first byte says what
// it is: Raft's own traffic, or control - requests to join, propose and
// remove, each a length-prefixed JSON frame, answered the same way.
const (
	kindRaft    = 'R'
	kindControl = 'C'

	handshakeWait = 10 * time.Second
	idleWait      = 2 * time.Minute
	maxFrame      = MaxChange + 1<<16
)

// request is a control request.
type request struct {
	Op     string `json:"op"` // join, propose, remove
	ID     string `json:"id,omitempty"`
	Addr   string `json:"addr,omitempty"`
	Change []byte `json:"change,omitempty"`
}

// response is a control answer. Leader, without OK: ask the leader there;
// empty: there is no leader yet, ask again.
type response struct {
	OK       bool   `json:"ok,omitempty"`
	Leader   string `json:"leader,omitempty"`
	Result   []byte `json:"result,omitempty"`
	ApplyErr string `json:"apply_err,omitempty"` // the state machine's error
	Err      string `json:"err,omitempty"`
}

func writeFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxFrame {
		return ErrTooLarge
	}
	buf := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b))) //nolint:gosec // G115: at most maxFrame, checked above
	_, err = w.Write(append(buf, b...))
	return err
}

func readFrame(r io.Reader, v any) error {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > maxFrame {
		return ErrTooLarge
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// mux accepts connections and sorts them: Raft's to the stream layer, control
// ones to serve.
type mux struct {
	ln     net.Listener
	tls    *tls.Config
	stream *stream
	serve  func(net.Conn)

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

func (m *mux) run() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		if !m.track(c) {
			_ = c.Close()
			return
		}
		m.wg.Go(func() { m.sort(c) })
	}
}

func (m *mux) track(c net.Conn) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	m.conns[c] = struct{}{}
	return true
}

func (m *mux) untrack(c net.Conn) {
	m.mu.Lock()
	delete(m.conns, c)
	m.mu.Unlock()
}

func (m *mux) sort(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(handshakeWait))
	if m.tls != nil {
		tc := tls.Server(c, m.tls)
		if err := tc.Handshake(); err != nil {
			m.untrack(c)
			_ = c.Close()
			return
		}
		c = tc
	}
	var kind [1]byte
	if _, err := io.ReadFull(c, kind[:]); err != nil {
		m.untrack(c)
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	switch kind[0] {
	case kindRaft:
		m.untrack(c) // Raft owns it now, and closes it
		m.stream.push(c)
	case kindControl:
		defer m.untrack(c)
		defer func() { _ = c.Close() }()
		m.serve(c)
	default:
		m.untrack(c)
		_ = c.Close()
	}
}

func (m *mux) close() {
	m.mu.Lock()
	m.closed = true
	for c := range m.conns {
		_ = c.Close()
	}
	m.mu.Unlock()
	_ = m.ln.Close()
	m.wg.Wait()
}

// stream is the Raft transport's stream layer: connections the mux sorted,
// and Raft connections dialled out.
type stream struct {
	addr  net.Addr
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	dial  func(addr string, timeout time.Duration, kind byte) (net.Conn, error)
}

func (s *stream) push(c net.Conn) {
	select {
	case s.conns <- c:
	case <-s.done:
		_ = c.Close()
	}
}

func (s *stream) Accept() (net.Conn, error) {
	select {
	case c := <-s.conns:
		return c, nil
	case <-s.done:
		return nil, net.ErrClosed
	}
}

func (s *stream) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

func (s *stream) Addr() net.Addr { return s.addr }

func (s *stream) Dial(address hraft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	return s.dial(string(address), timeout, kindRaft)
}

// advertised is an address as a net.Addr.
type advertised string

func (a advertised) Network() string { return "tcp" }
func (a advertised) String() string  { return string(a) }

// dialer opens connections to members, TLS and the kind byte included.
type dialer struct {
	tls *tls.Config
}

func (d dialer) dial(addr string, timeout time.Duration, kind byte) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	if d.tls != nil {
		tc := tls.Client(c, d.tls)
		if err := tc.Handshake(); err != nil {
			_ = c.Close()
			return nil, err
		}
		c = tc
	}
	if _, err := c.Write([]byte{kind}); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// client sends control requests, keeping a connection to each member it
// talks to, and follows the answers to the leader.
type client struct {
	d dialer

	mu    sync.Mutex
	conns map[string]*ctlConn
}

type ctlConn struct {
	mu sync.Mutex
	c  net.Conn
}

// errNoLeader is an answer that the cluster has no leader just now.
var errNoLeader = errors.New("raft: the cluster has no leader")

// call sends req to the leader, starting from the members in addrs: it
// follows the answers to wherever the leader is, and waits through elections,
// until ctx is done.
func (cl *client) call(ctx context.Context, addrs []string, req request) (response, error) {
	var last error
	for {
		for _, a := range addrs {
			for hops := 0; a != "" && hops < 5; hops++ {
				resp, err := cl.once(ctx, a, req)
				if err != nil {
					last = err
					break
				}
				if resp.OK || resp.Err != "" {
					return resp, nil
				}
				if resp.Leader == "" {
					last = errNoLeader
					break
				}
				a = resp.Leader
			}
		}
		select {
		case <-ctx.Done():
			if last == nil {
				last = ctx.Err()
			}
			return response{}, fmt.Errorf("raft: %w (%w)", ctx.Err(), last)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// once sends req to the member at addr, on the connection kept for it - a new
// one if that one has failed.
func (cl *client) once(ctx context.Context, addr string, req request) (response, error) {
	cl.mu.Lock()
	cc := cl.conns[addr]
	if cc == nil {
		cc = &ctlConn{}
		cl.conns[addr] = cc
	}
	cl.mu.Unlock()
	cc.mu.Lock()
	defer cc.mu.Unlock()
	var resp response
	for try := 0; try < 2; try++ {
		if cc.c == nil {
			c, err := cl.d.dial(addr, min(deadline(ctx), handshakeWait), kindControl)
			if err != nil {
				return resp, err
			}
			cc.c = c
		}
		_ = cc.c.SetDeadline(time.Now().Add(deadline(ctx)))
		err := writeFrame(cc.c, req)
		if err == nil {
			err = readFrame(cc.c, &resp)
		}
		if err == nil {
			_ = cc.c.SetDeadline(time.Time{})
			return resp, nil
		}
		_ = cc.c.Close()
		cc.c = nil
		if errors.Is(err, ErrTooLarge) || ctx.Err() != nil {
			return resp, err
		}
	}
	return resp, fmt.Errorf("raft: no answer from %s", addr)
}

func (cl *client) close() {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	for _, cc := range cl.conns {
		cc.mu.Lock()
		if cc.c != nil {
			_ = cc.c.Close()
		}
		cc.mu.Unlock()
	}
	cl.conns = map[string]*ctlConn{}
}
