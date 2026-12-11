package raft_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dmartsapp/go-net/raft"
)

// counter is a state machine: a number every member keeps the same. A change
// is a number to add, as text; Apply returns the new total.
type counter struct {
	mu sync.Mutex
	n  int64
}

func (c *counter) Apply(change []byte) ([]byte, error) {
	d, err := strconv.ParseInt(string(change), 10, 64)
	if err != nil {
		return nil, err // every member returns the same error: the change is still applied, as nothing
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n += d
	return []byte(strconv.FormatInt(c.n, 10)), nil
}

func (c *counter) Snapshot() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return []byte(strconv.FormatInt(c.n, 10)), nil
}

func (c *counter) Restore(snapshot []byte) error {
	n, err := strconv.ParseInt(string(snapshot), 10, 64)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n = n
	return nil
}

func (c *counter) value() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// cluster starts n members on this machine's loopback address: the first
// starts the cluster, the others join through it.
func cluster(ctx context.Context, n int) ([]*raft.Node, []*counter) {
	secret := raft.NewSecret()
	var nodes []*raft.Node
	var states []*counter
	for i := range n {
		cfg := raft.Config{State: &counter{}, Secret: secret, Listen: "127.0.0.1:0", ID: fmt.Sprintf("node%d", i+1)}
		if i > 0 {
			cfg.Join = []string{nodes[0].Addr()}
		}
		node, err := raft.Start(ctx, cfg)
		if err != nil {
			log.Fatal(err)
		}
		nodes = append(nodes, node)
		states = append(states, cfg.State.(*counter))
	}
	return nodes, states
}

// Three members on one machine, a change proposed through one that does not
// lead, and every member applying it.
func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, states := cluster(ctx, 3)
	defer func() {
		for _, n := range nodes {
			_ = n.Close()
		}
	}()

	var follower *raft.Node
	for _, n := range nodes {
		if !n.IsLeader() {
			follower = n
		}
	}
	for _, d := range []string{"5", "10", "-3"} {
		total, err := follower.Propose(ctx, []byte(d)) // passed on to the leader
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("total", string(total))
	}

	// Propose returns once the leader has applied the change; the others apply
	// it a moment later.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if states[0].value() == 12 && states[1].value() == 12 && states[2].value() == 12 {
			break
		}
	}
	fmt.Println(states[0].value(), states[1].value(), states[2].value())
	// Output:
	// total 5
	// total 15
	// total 12
	// 12 12 12
}

func ExampleNewSecret() {
	secret := raft.NewSecret() // once, then give it to every member: a file, an env var, a secret store
	fmt.Println(len(secret))
	// Output: 43
}

// A member that keeps its state on disk, and comes back as itself after a
// restart. The secret comes from the environment, the same on every member.
func ExampleConfig() {
	cfg := raft.Config{
		State:     &counter{},
		Secret:    os.Getenv("CLUSTER_SECRET"),
		Join:      []string{"10.0.0.1:9700", "10.0.0.2:9700"}, // any member will do
		Listen:    ":9700",
		Advertise: "10.0.0.3:9700",
		ID:        "db3",
		Dir:       "/var/lib/myapp/raft",
		Logger:    slog.New(slog.NewTextHandler(os.Stderr, nil)),
	}
	node, err := raft.Start(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = node.Close() }()
	fmt.Println(node.ID(), node.Addr()) // db3 10.0.0.3:9700
}

// Members with certificates of your own, from go-net's ca module or any other
// CA, in place of the secret.
func ExampleConfig_tls() {
	cert, err := tls.LoadX509KeyPair("/etc/myapp/member.crt", "/etc/myapp/member.key")
	if err != nil {
		log.Fatal(err)
	}
	caPEM, err := os.ReadFile("/etc/myapp/ca.crt")
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)

	node, err := raft.Start(context.Background(), raft.Config{
		State: &counter{},
		TLS:   &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: roots},
		Join:  []string{"10.0.0.1:9700"},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = node.Close() }()
}

func ExampleStart() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// No Join: this member starts a cluster of its own, and leads it.
	node, err := raft.Start(ctx, raft.Config{State: &counter{}, Secret: raft.NewSecret(), Listen: "127.0.0.1:0"})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = node.Close() }()
	if _, _, err := node.WaitLeader(ctx); err != nil {
		log.Fatal(err)
	}
	fmt.Println(node.IsLeader())
	// Output: true
}

func ExampleStart_errors() {
	_, err := raft.Start(context.Background(), raft.Config{State: &counter{}})
	fmt.Println(err == raft.ErrNoSecurity)
	_, err = raft.Start(context.Background(), raft.Config{State: &counter{}, Secret: "short"})
	fmt.Println(err == raft.ErrShortSecret)
	// Output:
	// true
	// true
}

func ExampleNode() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, _ := cluster(ctx, 3)
	defer func() {
		for _, n := range nodes {
			_ = n.Close()
		}
	}()
	id, _, err := nodes[2].WaitLeader(ctx)
	if err != nil {
		log.Fatal(err)
	}
	leaders := 0
	for _, n := range nodes {
		if n.IsLeader() {
			leaders++
			fmt.Println(n.ID() == id)
		}
	}
	fmt.Println(leaders, "leader")
	// Output:
	// true
	// 1 leader
}

func ExampleNode_Addr() {
	ctx := context.Background()
	node, err := raft.Start(ctx, raft.Config{State: &counter{}, Secret: raft.NewSecret(), Listen: "127.0.0.1:0"})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = node.Close() }()
	fmt.Println(strings.HasPrefix(node.Addr(), "127.0.0.1:")) // what the next member gives as Join
	// Output: true
}

func ExampleNode_ID() {
	ctx := context.Background()
	// Without Dir an ID given is only the prefix: a restart is a new member.
	node, err := raft.Start(ctx, raft.Config{State: &counter{}, Secret: raft.NewSecret(), Listen: "127.0.0.1:0", ID: "web1"})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = node.Close() }()
	fmt.Println(strings.HasPrefix(node.ID(), "web1-"))
	// Output: true
}

func ExampleNode_IsLeader() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, _ := cluster(ctx, 3)
	defer func() {
		for _, n := range nodes {
			_ = n.Close()
		}
	}()
	if _, _, err := nodes[0].WaitLeader(ctx); err != nil {
		log.Fatal(err)
	}
	for _, n := range nodes {
		if n.IsLeader() {
			fmt.Println("the leader is one of the three")
		}
	}
	// Output: the leader is one of the three
}

func ExampleNode_Leader() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	node, err := raft.Start(ctx, raft.Config{State: &counter{}, Secret: raft.NewSecret(), Listen: "127.0.0.1:0"})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = node.Close() }()
	if _, _, err := node.WaitLeader(ctx); err != nil {
		log.Fatal(err)
	}
	id, addr := node.Leader() // "" while there is none
	fmt.Println(id == node.ID(), addr == node.Addr())
	// Output: true true
}

// Run a job on whichever member leads, and stop it when that changes.
func ExampleNode_Leadership() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	node, err := raft.Start(ctx, raft.Config{State: &counter{}, Secret: raft.NewSecret(), Listen: "127.0.0.1:0"})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = node.Close() }()

	select {
	case leading := <-node.Leadership():
		fmt.Println("leading:", leading) // start the job on true, stop it on false
	case <-ctx.Done():
		log.Fatal(ctx.Err())
	}
	// Output: leading: true
}

func ExampleNode_Members() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, _ := cluster(ctx, 3)
	defer func() {
		for _, n := range nodes {
			_ = n.Close()
		}
	}()
	if _, _, err := nodes[0].WaitLeader(ctx); err != nil {
		log.Fatal(err)
	}
	members, err := nodes[0].Members()
	if err != nil {
		log.Fatal(err)
	}
	leaders := 0
	for _, m := range members {
		if m.Leader {
			leaders++
		}
	}
	fmt.Println(len(members), "members,", leaders, "leader")
	// Output: 3 members, 1 leader
}

func ExampleMember() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, _ := cluster(ctx, 2)
	defer func() {
		for _, n := range nodes {
			_ = n.Close()
		}
	}()
	// The first member started the cluster and leads it; a member that has
	// only just joined may not have heard of everyone yet.
	members, err := nodes[0].Members()
	if err != nil {
		log.Fatal(err)
	}
	for _, m := range members {
		fmt.Println(m.ID[:5], strings.HasPrefix(m.Addr, "127.0.0.1:"), m.Leader)
	}
	// Output:
	// node1 true true
	// node2 true false
}

func ExampleNode_Propose() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	node, err := raft.Start(ctx, raft.Config{State: &counter{}, Secret: raft.NewSecret(), Listen: "127.0.0.1:0"})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = node.Close() }()

	total, err := node.Propose(ctx, []byte("7"))
	fmt.Println(string(total), err)
	_, err = node.Propose(ctx, []byte("seven")) // Apply's error comes back as Propose's
	fmt.Println(err)
	_, err = node.Propose(ctx, make([]byte, raft.MaxChange+1))
	fmt.Println(err == raft.ErrTooLarge)
	// Output:
	// 7 <nil>
	// strconv.ParseInt: parsing "seven": invalid syntax
	// true
}

func ExampleNode_WaitLeader() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, _ := cluster(ctx, 3)
	defer func() {
		for _, n := range nodes {
			_ = n.Close()
		}
	}()
	id, addr, err := nodes[1].WaitLeader(ctx)
	if err != nil {
		log.Fatal(err) // ctx ended first
	}
	for _, n := range nodes {
		if n.ID() == id {
			fmt.Println(n.IsLeader(), n.Addr() == addr)
		}
	}
	// Output: true true
}

// A member leaving for good: the other two carry on, and still have a majority.
func ExampleNode_Leave() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, _ := cluster(ctx, 3)
	defer func() { _ = nodes[0].Close() }()
	defer func() { _ = nodes[1].Close() }()

	if err := nodes[2].Leave(ctx); err != nil { // also closes it
		log.Fatal(err)
	}
	if _, err := nodes[0].Propose(ctx, []byte("1")); err != nil {
		log.Fatal(err)
	}
	members, _ := nodes[0].Members()
	fmt.Println(len(members), "members")
	// Output: 2 members
}

// A member whose machine is gone for good, taken out by another.
func ExampleNode_Remove() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, _ := cluster(ctx, 3)
	defer func() { _ = nodes[0].Close() }()
	defer func() { _ = nodes[1].Close() }()

	gone := nodes[2].ID()
	_ = nodes[2].Close() // the machine died; the others count it as down
	if err := nodes[0].Remove(ctx, gone); err != nil {
		log.Fatal(err)
	}
	members, _ := nodes[0].Members()
	fmt.Println(len(members), "members")
	// Output: 2 members
}

// Close stops a member without leaving: it is down, and the cluster expects it
// back. Started again with the same Dir, it is the same member.
func ExampleNode_Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "raft")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	secret := raft.NewSecret()

	node, err := raft.Start(ctx, raft.Config{State: &counter{}, Secret: secret, Listen: "127.0.0.1:0", Dir: dir, ID: "db1"})
	if err != nil {
		log.Fatal(err)
	}
	if _, err := node.Propose(ctx, []byte("42")); err != nil {
		log.Fatal(err)
	}
	addr := node.Addr()
	if err := node.Close(); err != nil {
		log.Fatal(err)
	}
	_, err = node.Propose(ctx, []byte("1"))
	fmt.Println(err == raft.ErrClosed)

	state := &counter{}
	again, err := raft.Start(ctx, raft.Config{State: state, Secret: secret, Listen: addr, Dir: dir})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	total, err := again.Propose(ctx, []byte("0"))
	fmt.Println(again.ID(), string(total), err)
	// Output:
	// true
	// db1 42 <nil>
}

func ExampleStateMachine() {
	// What the cluster does with a state machine, done by hand.
	var a counter
	if _, err := a.Apply([]byte("40")); err != nil {
		log.Fatal(err)
	}
	total, err := a.Apply([]byte("2"))
	if err != nil {
		log.Fatal(err)
	}
	snap, err := a.Snapshot()
	if err != nil {
		log.Fatal(err)
	}

	var b counter // a new member, started from the snapshot
	if err := b.Restore(snap); err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(total), b.value())
	// Output: 42 42
}
