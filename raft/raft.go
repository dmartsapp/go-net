// Package raft keeps a state machine the same on several machines: a cluster
// of members that agree, by the Raft consensus protocol, on every change
// before any member applies it. Changes go through the leader; a member that
// is not the leader passes them on. A cluster of 3 keeps working with 1 member
// down, a cluster of 5 with 2.
//
// It wraps HashiCorp's Raft with what a program would otherwise write around
// it: one listening port for Raft and for joining and proposing, mutual TLS
// between members from a shared secret alone, changes forwarded to the
// leader, and members that rejoin after a restart replacing their old selves.
//
// A program gives its state machine and the cluster's secret; everything else
// has a default. The first member is started without Join, and starts the
// cluster; the others join through any member:
//
//	secret := raft.NewSecret() // once, for the whole cluster; keep it safe
//
//	// On the first machine:
//	node, err := raft.Start(ctx, raft.Config{State: kv, Secret: secret})
//
//	// On the others:
//	node, err := raft.Start(ctx, raft.Config{State: kv, Secret: secret, Join: []string{"10.0.0.1:9700"}})
//
//	// On any of them:
//	result, err := node.Propose(ctx, []byte(`{"set":"color","to":"blue"}`))
//
// Every member applies every change, in the same order, by calling the state
// machine's Apply; Propose returns what Apply returned on the leader.
//
// It needs no privileges: the default port, 9700, is above 1024.
package raft

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"time"
)

// StateMachine is what the cluster keeps the same on every member.
//
// Apply must be deterministic: given the same changes in the same order, every
// member must end in the same state and return the same results - so no
// clocks, random numbers or outside reads inside it; put those in the change
// itself. An error Apply returns is a result like any other: the change is
// still in the log, and every member gets the same error.
//
// Snapshot and Restore let a member start from a copy of the state rather than
// replaying every change since the cluster began. Snapshot is never called at
// the same time as Apply.
type StateMachine interface {
	Apply(change []byte) ([]byte, error)
	Snapshot() ([]byte, error)
	Restore(snapshot []byte) error
}

// DefaultPort is the port a member listens on unless Listen says otherwise.
const DefaultPort = 9700

// Config is a member's configuration. State is needed, and one of Secret,
// TLS and Insecure; the rest are optional.
type Config struct {
	// State is the state machine the cluster keeps.
	State StateMachine

	// Secret is the cluster's secret, the same on every member (NewSecret
	// makes one): members talk by mutual TLS with certificates made from it,
	// and only a machine with it can join. 16 characters or more.
	Secret string

	// Join is members to join through, as host:port - any of them; the
	// leader is found from there. Without it, this member starts a new
	// cluster of its own (unless Dir holds one already).
	Join []string

	// Listen is where this member listens, for Raft, joining and proposing:
	// ":9700" (every address, DefaultPort) unless given.
	Listen string

	// Advertise is the address other members reach this one at. By default:
	// Listen's address if it names one; else the address this machine
	// reaches the first of Join from; else the one it reaches the internet
	// from.
	Advertise string

	// ID names this member in the cluster: random unless given. With Dir it
	// is kept there, and a restart is the same member. Without Dir a restart
	// is a new member - it remembers no votes, so it must not pass for the
	// old one - and an ID given becomes its prefix (web1-4f2a9c).
	ID string

	// Dir keeps the log, the snapshots and the ID on disk, so the member
	// survives a restart with its state. "" keeps everything in memory: a
	// restarted member joins again and gets the state from the others.
	Dir string

	// TLS replaces Secret with certificates of your own (go-net/ca issues
	// them): Certificates is this member's, RootCAs (or ClientCAs) the CA
	// every member's certificate is from. A member is any holder of a
	// certificate from that CA, whatever its name - unless ServerName is
	// set, and then every member's certificate must be for that name.
	TLS *tls.Config

	// Insecure runs with no TLS at all: anyone who can reach the port can
	// join, read every change, and propose. For a lab only.
	Insecure bool

	// Logger receives Raft's warnings and errors; nil logs nothing.
	Logger *slog.Logger
}

// Member is a member of the cluster.
type Member struct {
	ID     string
	Addr   string
	Leader bool
}

// Errors.
var (
	// ErrNoState is returned when Config has no State.
	ErrNoState = errors.New("raft: the config has no State")
	// ErrNoSecurity is returned when Config has none of Secret, TLS and
	// Insecure.
	ErrNoSecurity = errors.New("raft: give the config a Secret (raft.NewSecret), a TLS config, or Insecure for a lab")
	// ErrShortSecret is returned for a Secret under 16 characters.
	ErrShortSecret = errors.New("raft: a secret is 16 characters or more (raft.NewSecret makes one)")
	// ErrClosed is returned by a Node that has been closed.
	ErrClosed = errors.New("raft: the node is closed")
	// ErrTooLarge is returned for a change over MaxChange.
	ErrTooLarge = errors.New("raft: the change is over MaxChange")
)

// MaxChange is the largest change Propose takes. Raft sends every change to
// every member: keep them small, and big data elsewhere.
const MaxChange = 8 << 20

// How long a call waits when its context has no deadline.
const defaultWait = 10 * time.Second

// deadline is how long is left of ctx, or defaultWait.
func deadline(ctx context.Context) time.Duration {
	if d, ok := ctx.Deadline(); ok {
		return max(time.Until(d), time.Millisecond)
	}
	return defaultWait
}
