package raft

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"
)

// kv is a state machine: "set k v" sets, "fail why" is refused.
type kv struct {
	mu sync.Mutex
	m  map[string]string
}

func newKV() *kv { return &kv{m: map[string]string{}} }

func (s *kv) Apply(change []byte) ([]byte, error) {
	f := strings.Fields(string(change))
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case len(f) == 3 && f[0] == "set":
		s.m[f[1]] = f[2]
		return []byte("ok " + f[1]), nil
	case len(f) >= 1 && f[0] == "fail":
		return nil, errors.New("refused: " + strings.Join(f[1:], " "))
	}
	return nil, errors.New("unknown change")
}

func (s *kv) Snapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.m)
}

func (s *kv) Restore(b []byte) error {
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	s.mu.Lock()
	s.m = m
	s.mu.Unlock()
	return nil
}

func (s *kv) get(k string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k]
}

func ctx(t *testing.T, d time.Duration) context.Context {
	c, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return c
}

// start starts a member on a loopback port of its own, closed at the end.
func start(t *testing.T, cfg Config) *Node {
	t.Helper()
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	n, err := Start(ctx(t, 20*time.Second), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// eventually waits for f to hold.
func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !f(); {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// three is a cluster of three, each with its state machine.
func three(t *testing.T, base Config) ([]*Node, []*kv) {
	t.Helper()
	var nodes []*Node
	var kvs []*kv
	for i := range 3 {
		c := base
		s := newKV()
		c.State = s
		if i > 0 {
			c.Join = []string{nodes[0].Addr()}
		}
		nodes = append(nodes, start(t, c))
		kvs = append(kvs, s)
	}
	if _, _, err := nodes[0].WaitLeader(ctx(t, 15*time.Second)); err != nil {
		t.Fatal(err)
	}
	return nodes, kvs
}

func TestClusterOfThree(t *testing.T) {
	nodes, kvs := three(t, Config{Secret: NewSecret(), ID: "kv"})
	for _, n := range nodes {
		if !strings.HasPrefix(n.ID(), "kv-") {
			t.Errorf("a member in memory gets its ID as a prefix: %s", n.ID())
		}
	}
	members, err := nodes[0].Members()
	if err != nil || len(members) != 3 {
		t.Fatalf("members %+v %v", members, err)
	}
	// Propose from every member, the followers included.
	for i, n := range nodes {
		res, err := n.Propose(ctx(t, 10*time.Second), []byte("set k"+string(rune('0'+i))+" v"))
		if err != nil || !strings.HasPrefix(string(res), "ok ") {
			t.Fatalf("propose on member %d: %q %v", i, res, err)
		}
	}
	for i, s := range kvs {
		eventually(t, "every member applied every change", func() bool {
			return s.get("k0") == "v" && s.get("k1") == "v" && s.get("k2") == "v"
		})
		_ = i
	}
	// The state machine's error comes back from any member, as an error.
	for _, n := range nodes {
		if _, err := n.Propose(ctx(t, 10*time.Second), []byte("fail no reason")); err == nil || err.Error() != "refused: no reason" {
			t.Errorf("an Apply error: %v", err)
		}
	}
	leaders := 0
	for _, n := range nodes {
		if n.IsLeader() {
			leaders++
		}
	}
	if leaders != 1 {
		t.Errorf("%d leaders", leaders)
	}
	if _, err := nodes[1].Propose(ctx(t, time.Second), make([]byte, MaxChange+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a change over MaxChange: %v", err)
	}
}

func TestFailoverAndRemove(t *testing.T) {
	nodes, kvs := three(t, Config{Secret: NewSecret()})
	var leader *Node
	var rest []*Node
	var restKV []*kv
	for i, n := range nodes {
		if n.IsLeader() {
			leader = n
		} else {
			rest, restKV = append(rest, n), append(restKV, kvs[i])
		}
	}
	if _, err := rest[0].Propose(ctx(t, 10*time.Second), []byte("set before x")); err != nil {
		t.Fatal(err)
	}
	gone := leader.ID()
	_ = leader.Close()
	// Two of three: still a majority. A new leader, and changes go on.
	eventually(t, "a new leader", func() bool { id, _ := rest[0].Leader(); return id != "" && id != gone })
	if _, err := rest[1].Propose(ctx(t, 15*time.Second), []byte("set after y")); err != nil {
		t.Fatal(err)
	}
	for _, s := range restKV {
		eventually(t, "both applied", func() bool { return s.get("before") == "x" && s.get("after") == "y" })
	}
	if err := rest[0].Remove(ctx(t, 10*time.Second), gone); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the dead member removed", func() bool {
		m, _ := rest[1].Members()
		return len(m) == 2
	})
	if _, err := leader.Propose(ctx(t, time.Second), []byte("set z z")); !errors.Is(err, ErrClosed) {
		t.Errorf("proposing on a closed member: %v", err)
	}
}

// A member in memory that restarts comes back as a new member at the same
// address, and replaces its old self.
func TestRestartInMemoryReplacesItself(t *testing.T) {
	secret := NewSecret()
	nodes, _ := three(t, Config{Secret: secret})
	var follower *Node
	for _, n := range nodes {
		if !n.IsLeader() {
			follower = n
		}
	}
	old, addr := follower.ID(), follower.Addr()
	_ = follower.Close()
	s := newKV()
	again := start(t, Config{State: s, Secret: secret, Listen: addr, Join: []string{nodes[0].Addr(), nodes[1].Addr(), nodes[2].Addr()}})
	if again.ID() == old {
		t.Fatal("restarted in memory with the same ID")
	}
	eventually(t, "the old self replaced", func() bool {
		m, _ := again.Members()
		if len(m) != 3 {
			return false
		}
		for _, x := range m {
			if x.ID == old {
				return false
			}
		}
		return true
	})
	if _, err := again.Propose(ctx(t, 10*time.Second), []byte("set back yes")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the new member applies", func() bool { return s.get("back") == "yes" })
}

// A member with Dir is the same member after a restart, with its state.
func TestRestartFromDir(t *testing.T) {
	dir := t.TempDir()
	secret := NewSecret()
	s := newKV()
	n, err := Start(ctx(t, 20*time.Second), Config{State: s, Secret: secret, Dir: dir, ID: "db1", Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if n.ID() != "db1" {
		t.Errorf("ID %s", n.ID())
	}
	if _, _, err := n.WaitLeader(ctx(t, 15*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Propose(ctx(t, 10*time.Second), []byte("set kept yes")); err != nil {
		t.Fatal(err)
	}
	addr := n.Addr()
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := newKV()
	n2 := start(t, Config{State: s2, Secret: secret, Dir: dir, Listen: addr})
	if n2.ID() != "db1" {
		t.Errorf("after a restart: ID %s, want db1", n2.ID())
	}
	eventually(t, "the state replayed", func() bool { return s2.get("kept") == "yes" })
	if _, err := Start(ctx(t, time.Second), Config{State: newKV(), Secret: secret, Dir: dir, ID: "other", Listen: "127.0.0.1:0"}); err == nil {
		t.Error("a Dir of db1 started as other")
	}
}

func TestWrongSecretCannotJoin(t *testing.T) {
	first := start(t, Config{State: newKV(), Secret: NewSecret()})
	if _, _, err := first.WaitLeader(ctx(t, 15*time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err := Start(ctx(t, 3*time.Second), Config{State: newKV(), Secret: NewSecret(), Listen: "127.0.0.1:0", Join: []string{first.Addr()}})
	if err == nil {
		t.Fatal("joined with another secret")
	}
	_, err = Start(ctx(t, 3*time.Second), Config{State: newKV(), Insecure: true, Listen: "127.0.0.1:0", Join: []string{first.Addr()}})
	if err == nil {
		t.Fatal("joined without TLS")
	}
	if m, _ := first.Members(); len(m) != 1 {
		t.Errorf("members %+v", m)
	}
}

func TestInsecureLab(t *testing.T) {
	nodes, kvs := three(t, Config{Insecure: true})
	if _, err := nodes[2].Propose(ctx(t, 10*time.Second), []byte("set lab yes")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "applied", func() bool { return kvs[0].get("lab") == "yes" })
}

// testCA is a CA of the test's own, as go-net/ca would make: ECDSA P-256.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T) testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{c, key}
}

func (ca testCA) member(t *testing.T, name string) *tls.Config {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, RootCAs: pool}
}

func TestOwnCertificates(t *testing.T) {
	ca := newCA(t)
	first := start(t, Config{State: newKV(), TLS: ca.member(t, "a")})
	if _, _, err := first.WaitLeader(ctx(t, 15*time.Second)); err != nil {
		t.Fatal(err)
	}
	s := newKV()
	second := start(t, Config{State: s, TLS: ca.member(t, "b"), Join: []string{first.Addr()}})
	if _, err := second.Propose(ctx(t, 10*time.Second), []byte("set own yes")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "applied", func() bool { return s.get("own") == "yes" })
	// A certificate from another CA is not a member.
	other := newCA(t)
	if _, err := Start(ctx(t, 3*time.Second), Config{State: newKV(), TLS: other.member(t, "c"), Listen: "127.0.0.1:0", Join: []string{first.Addr()}}); err == nil {
		t.Error("joined with another CA's certificate")
	}
	if _, err := Start(ctx(t, time.Second), Config{State: newKV(), TLS: &tls.Config{}, Listen: "127.0.0.1:0"}); !errors.Is(err, errNoCA) {
		t.Errorf("a TLS config without a CA: %v", err)
	}
}

func TestConfigNeeds(t *testing.T) {
	for want, cfg := range map[error]Config{
		ErrNoState:     {Secret: NewSecret()},
		ErrNoSecurity:  {State: newKV()},
		ErrShortSecret: {State: newKV(), Secret: "short"},
	} {
		if _, err := Start(context.Background(), cfg); !errors.Is(err, want) {
			t.Errorf("%+v: %v, want %v", cfg, err, want)
		}
	}
	if s := NewSecret(); len(s) != 43 || s == NewSecret() {
		t.Errorf("NewSecret: %q", s)
	}
}

func TestLeadershipAndDefaults(t *testing.T) {
	n := start(t, Config{State: newKV(), Secret: NewSecret()})
	select {
	case v := <-n.Leadership():
		if !v {
			t.Error("a cluster of one: not the leader")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("no leadership news")
	}
	if !n.IsLeader() || !strings.HasPrefix(n.ID(), "member-") || !strings.HasPrefix(n.Addr(), "127.0.0.1:") {
		t.Errorf("leader %v, ID %s, address %s", n.IsLeader(), n.ID(), n.Addr())
	}
}

// The secret makes the same CA on every member, byte for byte.
func TestSecretCAIsTheSameEverywhere(t *testing.T) {
	secret := NewSecret()
	a, _, err := clusterCA(secret)
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := clusterCA(secret)
	c, _, _ := clusterCA(NewSecret())
	if !a.Equal(b) || a.Equal(c) {
		t.Error("the CA from a secret is not the same each time, or not different for another")
	}
}

func TestLogBridge(t *testing.T) {
	var buf strings.Builder
	w := slogWriter{slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}))}
	_, _ = w.Write([]byte(`{"@level":"warn","@message":"failed to get previous log","index":3}` + "\n" +
		`{"@level":"error","@message":"failed to contact","peer":"m2","error":"refused"}` + "\nnot json\n"))
	got := buf.String()
	if strings.Contains(got, "previous log") || !strings.Contains(got, `level=ERROR msg="raft: failed to contact" error=refused peer=m2`) || !strings.Contains(got, "not json") {
		t.Errorf("bridged:\n%s", got)
	}
	if hclogFor(nil) == nil {
		t.Error("no logger for nil")
	}
}

func TestBoltStore(t *testing.T) {
	s, err := openBolt(t.TempDir() + "/raft.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if i, _ := s.FirstIndex(); i != 0 {
		t.Errorf("empty: first %d", i)
	}
	at := time.Unix(1700000000, 123)
	var logs []*hraft.Log
	for i := uint64(1); i <= 5; i++ {
		logs = append(logs, &hraft.Log{Index: i, Term: 2, Type: hraft.LogCommand, Data: []byte{byte(i)}, AppendedAt: at})
	}
	logs[2].Extensions = []byte("ext")
	logs[3].Data = nil
	if err := s.StoreLogs(logs); err != nil {
		t.Fatal(err)
	}
	first, _ := s.FirstIndex()
	last, _ := s.LastIndex()
	if first != 1 || last != 5 {
		t.Errorf("first %d last %d", first, last)
	}
	for _, want := range logs {
		var got hraft.Log
		if err := s.GetLog(want.Index, &got); err != nil {
			t.Fatal(err)
		}
		if got.Index != want.Index || got.Term != want.Term || got.Type != want.Type || !bytes.Equal(got.Data, want.Data) ||
			!bytes.Equal(got.Extensions, want.Extensions) || !got.AppendedAt.Equal(want.AppendedAt) {
			t.Errorf("log %d: %+v, want %+v", want.Index, got, want)
		}
	}
	if err := s.DeleteRange(1, 3); err != nil {
		t.Fatal(err)
	}
	if first, _ := s.FirstIndex(); first != 4 {
		t.Errorf("after deleting 1-3: first %d", first)
	}
	var l hraft.Log
	if err := s.GetLog(2, &l); !errors.Is(err, hraft.ErrLogNotFound) {
		t.Errorf("a deleted log: %v", err)
	}
	if _, err := s.GetUint64([]byte("CurrentTerm")); err == nil || err.Error() != "not found" {
		t.Errorf("a value never set: %v", err)
	}
	_ = s.SetUint64([]byte("CurrentTerm"), 7)
	_ = s.Set([]byte("LastVoteCand"), []byte("m1"))
	if v, _ := s.GetUint64([]byte("CurrentTerm")); v != 7 {
		t.Errorf("term %d", v)
	}
	if v, _ := s.Get([]byte("LastVoteCand")); string(v) != "m1" {
		t.Errorf("vote %q", v)
	}
	for _, bad := range [][]byte{nil, {9}, append([]byte{1}, make([]byte, 25)...)[:20], append(encodeLog(logs[0]), 0)} {
		if err := decodeLog(bad, &l); !errors.Is(err, errBadLog) {
			t.Errorf("decoding %x: %v", bad, err)
		}
	}
}
