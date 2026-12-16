package raft

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	hraft "github.com/hashicorp/raft"
)

// Node is this machine's member of the cluster, as [Start] returns it. Its
// methods are safe for concurrent use, except that [Node.Leadership]'s
// channel has one reader. Close it (or Leave) when done.
//
// Timing is HashiCorp Raft's default: a leader that stops is noticed and
// replaced in about one to two seconds (1 s heartbeat and election
// timeouts), and a member takes a snapshot every 2 minutes if at least 8192
// changes were applied since the last one, keeping the 10240 changes before
// it in the log for members that fall behind.
type Node struct {
	id, addr string
	r        *hraft.Raft
	trans    *hraft.NetworkTransport
	mux      *mux
	cl       *client
	bolt     *boltStore
	lead     chan bool
	stop     chan struct{}
	wg       sync.WaitGroup

	closeOnce sync.Once
	closeErr  error
}

// Start starts this machine's member: it listens, then either starts a new
// cluster (no Join, nothing in Dir), carries on as the member Dir holds (a
// restart, which the cluster knows), or joins one through Join - asking each
// address in turn, following them to the leader, and trying again every 200
// milliseconds until a member lets it in or ctx is done. A member already in
// the cluster at the same address but with another ID (its former self, from
// before a restart without Dir) is replaced. ctx bounds only the start; the
// Node runs until Close.
//
// The errors: [ErrNoState]; [ErrNoSecurity] or [ErrShortSecret]; a TLS config
// without RootCAs or ClientCAs; the port taken or Listen unusable; Dir not
// writable, held by another process (after 2 seconds), or holding another
// member's ID than Config.ID; and a join that did not happen before ctx was
// done, which wraps ctx's error. On error nothing is left running.
func Start(ctx context.Context, cfg Config) (*Node, error) {
	if cfg.State == nil {
		return nil, ErrNoState
	}
	id, err := memberID(cfg)
	if err != nil {
		return nil, err
	}
	sec, err := secure(cfg, id)
	if err != nil {
		return nil, err
	}
	listen := cfg.Listen
	if listen == "" {
		listen = ":" + strconv.Itoa(DefaultPort)
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("raft: %w", err)
	}
	addr, err := advertise(cfg, ln.Addr().(*net.TCPAddr))
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	n := &Node{id: id, addr: addr, lead: make(chan bool, 1), stop: make(chan struct{})}
	d := dialer{tls: sec.client}
	n.cl = &client{d: d, conns: map[string]*ctlConn{}}
	st := &stream{addr: advertised(addr), conns: make(chan net.Conn), done: make(chan struct{}), dial: d.dial}
	n.mux = &mux{ln: ln, tls: sec.server, stream: st, serve: n.serve, conns: map[net.Conn]struct{}{}}

	logger := hclogFor(cfg.Logger)
	n.trans = hraft.NewNetworkTransportWithConfig(&hraft.NetworkTransportConfig{Stream: st, MaxPool: 3, Timeout: 10 * time.Second, Logger: logger})

	conf := hraft.DefaultConfig()
	conf.LocalID = hraft.ServerID(id)
	conf.Logger = logger
	conf.ShutdownOnRemove = true
	conf.NoLegacyTelemetry = true
	notify := make(chan bool, 8)
	conf.NotifyCh = notify

	var logs hraft.LogStore
	var stable hraft.StableStore
	var snaps hraft.SnapshotStore
	if cfg.Dir == "" {
		mem := hraft.NewInmemStore()
		logs, stable, snaps = mem, mem, hraft.NewInmemSnapshotStore()
	} else {
		n.bolt, err = openBolt(filepath.Join(cfg.Dir, "raft.db"))
		if err == nil {
			snaps, err = hraft.NewFileSnapshotStore(cfg.Dir, 2, io.Discard)
		}
		if err != nil {
			n.abort()
			return nil, fmt.Errorf("raft: %w", err)
		}
		logs, stable = n.bolt, n.bolt
	}
	existing, err := hraft.HasExistingState(logs, stable, snaps)
	if err != nil {
		n.abort()
		return nil, fmt.Errorf("raft: %w", err)
	}
	n.r, err = hraft.NewRaft(conf, fsm{cfg.State}, logs, stable, snaps, n.trans)
	if err != nil {
		n.abort()
		return nil, fmt.Errorf("raft: %w", err)
	}
	go n.mux.run()
	n.wg.Go(func() { n.watch(notify) })

	switch {
	case existing:
		// A member restarted with its state: the cluster knows it.
	case len(cfg.Join) == 0:
		boot := hraft.Configuration{Servers: []hraft.Server{{Suffrage: hraft.Voter, ID: hraft.ServerID(id), Address: hraft.ServerAddress(addr)}}}
		if err := n.r.BootstrapCluster(boot).Error(); err != nil && !errors.Is(err, hraft.ErrCantBootstrap) {
			_ = n.Close()
			return nil, fmt.Errorf("raft: starting the cluster: %w", err)
		}
	default:
		resp, err := n.cl.call(ctx, cfg.Join, request{Op: "join", ID: id, Addr: addr})
		if err == nil && resp.Err != "" {
			err = errors.New(resp.Err)
		}
		if err != nil {
			_ = n.Close()
			return nil, fmt.Errorf("raft: joining through %s: %w", strings.Join(cfg.Join, ", "), err)
		}
	}
	return n, nil
}

// abort undoes a Start that failed before Raft ran.
func (n *Node) abort() {
	_ = n.trans.Close()
	n.mux.close()
	if n.bolt != nil {
		_ = n.bolt.Close()
	}
}

// memberID is this member's ID: kept in Dir, or new.
func memberID(cfg Config) (string, error) {
	random := func() string {
		b := make([]byte, 3)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	if cfg.Dir == "" {
		if cfg.ID != "" {
			return cfg.ID + "-" + random(), nil
		}
		return "member-" + random(), nil
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return "", fmt.Errorf("raft: %w", err)
	}
	file := filepath.Join(cfg.Dir, "id")
	if b, err := os.ReadFile(file); err == nil { //nolint:gosec // G304: the caller's directory, and a name of our own
		kept := strings.TrimSpace(string(b))
		if cfg.ID != "" && cfg.ID != kept {
			return "", fmt.Errorf("raft: %s is member %q, not %q", cfg.Dir, kept, cfg.ID)
		}
		return kept, nil
	}
	id := cfg.ID
	if id == "" {
		id = "member-" + random()
	}
	if err := os.WriteFile(file, []byte(id+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("raft: %w", err)
	}
	return id, nil
}

// advertise is the address other members reach this one at.
func advertise(cfg Config, l *net.TCPAddr) (string, error) {
	if cfg.Advertise != "" {
		if _, _, err := net.SplitHostPort(cfg.Advertise); err != nil {
			return net.JoinHostPort(cfg.Advertise, strconv.Itoa(l.Port)), nil
		}
		return cfg.Advertise, nil
	}
	port := strconv.Itoa(l.Port)
	if !l.IP.IsUnspecified() {
		return net.JoinHostPort(l.IP.String(), port), nil
	}
	// The address this machine sends from, to the first member to join or to
	// the internet: connecting a UDP socket sends nothing.
	targets := append([]string{}, cfg.Join...)
	targets = append(targets, "192.0.2.1:9", "[2001:db8::1]:9")
	for _, t := range targets {
		if c, err := net.Dial("udp", t); err == nil {
			ip := c.LocalAddr().(*net.UDPAddr).IP
			_ = c.Close()
			if !ip.IsUnspecified() {
				return net.JoinHostPort(ip.String(), port), nil
			}
		}
	}
	return net.JoinHostPort("127.0.0.1", port), nil
}

// watch passes leadership changes on, the latest only.
func (n *Node) watch(notify <-chan bool) {
	for {
		select {
		case v := <-notify:
			select {
			case <-n.lead:
			default:
			}
			n.lead <- v
		case <-n.stop:
			return
		}
	}
}

// serve answers a member's control requests.
func (n *Node) serve(c net.Conn) {
	for {
		_ = c.SetReadDeadline(time.Now().Add(idleWait))
		var req request
		if err := readFrame(c, &req); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		if err := writeFrame(c, n.handle(req)); err != nil {
			return
		}
	}
}

func (n *Node) handle(req request) response {
	if n.r.State() != hraft.Leader {
		addr, _ := n.r.LeaderWithID()
		return response{Leader: string(addr)}
	}
	switch req.Op {
	case "join":
		if err := n.admit(req.ID, req.Addr); err != nil {
			return response{Err: err.Error()}
		}
		return response{OK: true}
	case "propose":
		res, err := n.apply(req.Change, defaultWait)
		if errors.Is(err, hraft.ErrNotLeader) || errors.Is(err, hraft.ErrLeadershipLost) {
			addr, _ := n.r.LeaderWithID()
			return response{Leader: string(addr)}
		}
		var ae applyError
		if errors.As(err, &ae) {
			return response{OK: true, Result: res, ApplyErr: ae.msg}
		}
		if err != nil {
			return response{Err: err.Error()}
		}
		return response{OK: true, Result: res}
	case "remove":
		if err := n.r.RemoveServer(hraft.ServerID(req.ID), 0, defaultWait).Error(); err != nil {
			return response{Err: err.Error()}
		}
		return response{OK: true}
	}
	return response{Err: fmt.Sprintf("raft: unknown request %q", req.Op)}
}

// admit adds a member - first removing any other at its address, its former
// self from before a restart.
func (n *Node) admit(id, addr string) error {
	if id == "" || addr == "" {
		return errors.New("raft: a join needs an ID and an address")
	}
	f := n.r.GetConfiguration()
	if err := f.Error(); err != nil {
		return err
	}
	for _, s := range f.Configuration().Servers {
		if string(s.Address) == addr && string(s.ID) != id {
			if err := n.r.RemoveServer(s.ID, 0, defaultWait).Error(); err != nil {
				return err
			}
		}
	}
	return n.r.AddVoter(hraft.ServerID(id), hraft.ServerAddress(addr), 0, defaultWait).Error()
}

// apply applies a change here, the leader.
func (n *Node) apply(change []byte, wait time.Duration) ([]byte, error) {
	f := n.r.Apply(change, wait)
	if err := f.Error(); err != nil {
		return nil, err
	}
	res, _ := f.Response().(result)
	if res.err != nil {
		return res.b, applyError{res.err.Error(), res.err}
	}
	return res.b, nil
}

// applyError is the state machine's error, as opposed to the cluster's.
type applyError struct {
	msg string
	err error // here, on the leader; nil when it came over the wire
}

func (e applyError) Error() string { return e.msg }
func (e applyError) Unwrap() error { return e.err }

// Propose has the cluster apply a change, and returns what the state machine
// returned on the leader. It goes to the leader, from any member, and waits
// through an election until ctx is done; without a deadline on ctx, the leader
// waits at most 10 seconds for the change to be committed. Every member
// applies it, in the same order as every other change.
//
// An error the state machine's Apply returned is returned too, with the
// result: on the leader it is Apply's own error, so errors.Is works; from
// another member it carries Apply's message only. Other errors mean the change
// may or may not have been applied: [ErrTooLarge] (not sent), [ErrClosed],
// ctx ending (wrapped), or the cluster failing to commit it in time. Make
// changes safe to apply twice when a caller retries them.
func (n *Node) Propose(ctx context.Context, change []byte) ([]byte, error) {
	if len(change) > MaxChange {
		return nil, ErrTooLarge
	}
	if n.closed() {
		return nil, ErrClosed
	}
	for {
		if n.r.State() == hraft.Leader {
			res, err := n.apply(change, deadline(ctx))
			var ae applyError
			if errors.As(err, &ae) {
				return res, ae.err
			}
			if !errors.Is(err, hraft.ErrNotLeader) && !errors.Is(err, hraft.ErrLeadershipLost) {
				return res, err
			}
		}
		_, leader := n.Leader()
		if leader == "" || leader == n.addr {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("raft: %w (%w)", ctx.Err(), errNoLeader)
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		resp, err := n.cl.call(ctx, []string{leader}, request{Op: "propose", Change: change})
		if err != nil {
			return nil, err
		}
		if resp.Err != "" {
			return nil, errors.New(resp.Err)
		}
		if resp.ApplyErr != "" {
			return resp.Result, applyError{msg: resp.ApplyErr}
		}
		return resp.Result, nil
	}
}

// ID is this member's ID: [Config.ID] (with its random suffix without Dir), or the one made for it.
func (n *Node) ID() string { return n.id }

// Addr is the address other members reach this one at, host:port, as
// [Config.Advertise] gives it or Start worked it out.
func (n *Node) Addr() string { return n.addr }

// Leader is the leader's ID and address as this member knows them, "" for
// both while there is none (during an election, or when this member is cut
// off from the majority).
func (n *Node) Leader() (id, addr string) {
	a, i := n.r.LeaderWithID()
	return string(i), string(a)
}

// IsLeader reports whether this member leads now. Leadership can change at
// any moment; to act only while leading, follow [Node.Leadership].
func (n *Node) IsLeader() bool { return n.r.State() == hraft.Leader }

// Leadership tells when this member becomes the leader (true) and stops being
// it (false). It holds the latest change only: a reader that falls behind gets
// where things stand, not every step. One reader; it is never closed, so stop
// reading when the Node is closed.
func (n *Node) Leadership() <-chan bool { return n.lead }

// WaitLeader waits until the cluster has a leader, checking every 50
// milliseconds, and returns its ID and address. When ctx is done first the
// error wraps ctx's error.
func (n *Node) WaitLeader(ctx context.Context) (id, addr string, err error) {
	for {
		if id, addr = n.Leader(); addr != "" {
			return id, addr, nil
		}
		select {
		case <-ctx.Done():
			return "", "", fmt.Errorf("raft: %w (%w)", ctx.Err(), errNoLeader)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Members is the cluster's members, as this member knows them (the latest
// membership it has seen), with the one it believes leads marked. A member
// that is down is still a member until removed. The error is Raft's, after
// Close for one.
func (n *Node) Members() ([]Member, error) {
	f := n.r.GetConfiguration()
	if err := f.Error(); err != nil {
		return nil, err
	}
	_, leader := n.r.LeaderWithID()
	var out []Member
	for _, s := range f.Configuration().Servers {
		out = append(out, Member{ID: string(s.ID), Addr: string(s.Address), Leader: s.ID == leader})
	}
	return out, nil
}

// Remove takes the member with ID id out of the cluster - one that is gone
// for good, so it no longer counts towards the majority. It goes to the
// leader from any member, waiting for one until ctx is done. Removing the
// leader makes the others elect a new one; an ID that is no member is no
// error. A member removed while running stops taking part. Without a deadline
// on ctx it waits at most 10 seconds.
func (n *Node) Remove(ctx context.Context, id string) error {
	if n.IsLeader() {
		return n.r.RemoveServer(hraft.ServerID(id), 0, deadline(ctx)).Error()
	}
	_, leader := n.Leader()
	if leader == "" {
		if _, leader, _ = n.WaitLeader(ctx); leader == "" {
			return errNoLeader
		}
	}
	resp, err := n.cl.call(ctx, []string{leader}, request{Op: "remove", ID: id})
	if err == nil && resp.Err != "" {
		err = errors.New(resp.Err)
	}
	return err
}

// Leave takes this member out of the cluster, as [Node.Remove] would, then
// closes it, so the others no longer count it. The error is Remove's, or
// else Close's; the member is closed either way. With Dir, the directory
// still holds the old state: remove it before starting a new member there.
func (n *Node) Leave(ctx context.Context) error {
	err := n.Remove(ctx, n.id)
	if cerr := n.Close(); err == nil {
		err = cerr
	}
	return err
}

func (n *Node) closed() bool {
	select {
	case <-n.stop:
		return true
	default:
		return false
	}
}

// Close stops this member, without leaving the cluster: the others count it as
// down until it is back, or removed. It closes the port, the connections and
// the files in Dir; after it, Propose returns [ErrClosed]. Calling it again
// returns the first call's result.
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		close(n.stop)
		n.closeErr = n.r.Shutdown().Error()
		_ = n.trans.Close()
		n.mux.close()
		n.cl.close()
		n.wg.Wait()
		if n.bolt != nil {
			if err := n.bolt.Close(); n.closeErr == nil {
				n.closeErr = err
			}
		}
	})
	return n.closeErr
}

// fsm is the state machine, as HashiCorp's Raft wants it.
type fsm struct{ sm StateMachine }

type result struct {
	b   []byte
	err error
}

func (f fsm) Apply(l *hraft.Log) any {
	if l.Type != hraft.LogCommand {
		return nil
	}
	b, err := f.sm.Apply(l.Data)
	return result{b, err}
}

func (f fsm) Snapshot() (hraft.FSMSnapshot, error) {
	b, err := f.sm.Snapshot()
	if err != nil {
		return nil, err
	}
	return snapshot(b), nil
}

func (f fsm) Restore(rc io.ReadCloser) error {
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	return f.sm.Restore(b)
}

type snapshot []byte

func (s snapshot) Persist(sink hraft.SnapshotSink) error {
	if _, err := sink.Write(s); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (snapshot) Release() {}
