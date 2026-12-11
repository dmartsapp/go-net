// Command raft shows the raft module: a key-value store kept the same on
// several machines.
//
//	go run ./raft secret                                   # once, for the whole cluster
//	go run ./raft member -secret S                         # the first machine: starts the cluster
//	go run ./raft member -secret S -join 10.0.0.1:9700     # each other machine
//	go run ./raft member -secret S -dir /var/lib/kv        # keeps its state over a restart
//	go run ./raft demo                                     # three members in this process, a failover
//
// A member reads commands from its input: set KEY VALUE, get KEY, members,
// leader, leave.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/dmartsapp/go-net/raft"
)

// store is the state machine: a map, changed by "set KEY VALUE".
type store struct {
	mu sync.Mutex
	m  map[string]string
}

func newStore() *store { return &store{m: map[string]string{}} }

func (s *store) Apply(change []byte) ([]byte, error) {
	k, v, ok := strings.Cut(strings.TrimPrefix(string(change), "set "), " ")
	if !strings.HasPrefix(string(change), "set ") || !ok || k == "" {
		return nil, fmt.Errorf("not a change: %q", change)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.m[k]
	s.m[k] = v
	return []byte(old), nil // the value it replaced
}

func (s *store) Snapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.m)
}

func (s *store) Restore(b []byte) error {
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	s.mu.Lock()
	s.m = m
	s.mu.Unlock()
	return nil
}

func (s *store) get(k string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k]
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "secret":
		fmt.Println(raft.NewSecret())
	case "member":
		member(os.Args[2:])
	case "demo":
		if err := demo(); err != nil {
			die(err)
		}
	default:
		usage()
	}
}

func member(args []string) {
	fs := flag.NewFlagSet("member", flag.ExitOnError)
	secret := fs.String("secret", os.Getenv("RAFT_SECRET"), "the cluster's secret (or $RAFT_SECRET)")
	join := fs.String("join", "", "members to join through, comma-separated; none: start a cluster")
	listen := fs.String("listen", "", "where to listen (default :9700)")
	dir := fs.String("dir", "", "where to keep the state (default: memory)")
	id := fs.String("id", "", "this member's ID (default: random)")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cfg := raft.Config{State: newStore(), Secret: *secret, Listen: *listen, Dir: *dir, ID: *id,
		Logger: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	if *join != "" {
		cfg.Join = strings.Split(*join, ",")
	}
	s := cfg.State.(*store)
	n, err := raft.Start(ctx, cfg)
	if err != nil {
		die(err)
	}
	defer func() { _ = n.Close() }()
	fmt.Printf("member %s at %s\n", n.ID(), n.Addr())

	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case lead := <-n.Leadership():
			fmt.Println("leader:", lead)
		case line, ok := <-lines:
			if !ok {
				<-ctx.Done() // input closed: keep serving until Ctrl+C
				return
			}
			if command(ctx, n, s, line) {
				return
			}
		}
	}
}

// command runs one command; true: leave.
func command(ctx context.Context, n *raft.Node, s *store, line string) bool {
	f := strings.Fields(line)
	if len(f) == 0 {
		return false
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	switch {
	case f[0] == "set" && len(f) >= 3:
		old, err := n.Propose(c, []byte("set "+f[1]+" "+strings.Join(f[2:], " ")))
		if err != nil {
			fmt.Println("error:", err)
		} else {
			fmt.Printf("ok (was %q)\n", old)
		}
	case f[0] == "get" && len(f) == 2:
		fmt.Printf("%q\n", s.get(f[1])) // this member's copy: it may lag the leader by a moment
	case f[0] == "members":
		ms, err := n.Members()
		if err != nil {
			fmt.Println("error:", err)
		}
		for _, m := range ms {
			fmt.Printf("%s\t%s\tleader=%v\n", m.ID, m.Addr, m.Leader)
		}
	case f[0] == "leader":
		id, addr := n.Leader()
		fmt.Println(id, addr)
	case f[0] == "leave":
		if err := n.Leave(c); err != nil {
			fmt.Println("error:", err)
		}
		return true
	default:
		fmt.Println("commands: set KEY VALUE | get KEY | members | leader | leave")
	}
	return false
}

// demo runs three members on loopback, changes the state from a follower,
// stops the leader, and shows the other two carry on.
func demo() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	secret := raft.NewSecret()
	var nodes []*raft.Node
	var stores []*store
	for i := range 3 {
		s := newStore()
		cfg := raft.Config{State: s, Secret: secret, Listen: "127.0.0.1:0", ID: fmt.Sprintf("demo%d", i+1)}
		if i > 0 {
			cfg.Join = []string{nodes[0].Addr()}
		}
		n, err := raft.Start(ctx, cfg)
		if err != nil {
			return err
		}
		defer func() { _ = n.Close() }()
		nodes, stores = append(nodes, n), append(stores, s)
		fmt.Printf("started %s at %s\n", n.ID(), n.Addr())
	}
	leaderID, _, err := nodes[0].WaitLeader(ctx)
	if err != nil {
		return err
	}
	fmt.Println("leader:", leaderID)

	var follower, leader *raft.Node
	for _, n := range nodes {
		if n.IsLeader() {
			leader = n
		} else {
			follower = n
		}
	}
	if _, err := follower.Propose(ctx, []byte("set color blue")); err != nil {
		return err
	}
	fmt.Printf("%s proposed color=blue; it went to the leader\n", follower.ID())
	wait := func(k, v string, among []*store) error {
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			all := true
			for _, s := range among {
				all = all && s.get(k) == v
			}
			if all {
				return nil
			}
		}
		return fmt.Errorf("%s=%s did not reach every member", k, v)
	}
	if err := wait("color", "blue", stores); err != nil {
		return err
	}
	fmt.Println("every member has color=blue")
	if _, err := follower.Propose(ctx, []byte("bogus")); err != nil {
		fmt.Println("a change the state machine refuses comes back as an error:", err)
	}

	gone := leader.ID()
	_ = leader.Close()
	fmt.Printf("stopped the leader, %s\n", gone)
	var rest []*raft.Node
	var restStores []*store
	for i, n := range nodes {
		if n != leader {
			rest, restStores = append(rest, n), append(restStores, stores[i])
		}
	}
	for {
		if id, _ := rest[0].Leader(); id != "" && id != gone {
			fmt.Println("new leader:", id)
			break
		}
		if ctx.Err() != nil {
			return errors.New("no new leader")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := rest[1].Propose(ctx, []byte("set color green")); err != nil {
		return err
	}
	if err := wait("color", "green", restStores); err != nil {
		return err
	}
	fmt.Println("two of three carry on: color=green on both")
	if err := rest[0].Remove(ctx, gone); err != nil {
		return err
	}
	ms, _ := rest[0].Members()
	fmt.Printf("removed %s for good: %d members\n", gone, len(ms))
	fmt.Println("demo: ok")
	return nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: raft secret | member -secret S [-join HOST:PORT,...] [-listen ADDR] [-dir DIR] [-id ID] | demo")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
