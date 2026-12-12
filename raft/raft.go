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
//
// Apply, Snapshot and Restore are called from one goroutine, never two at a
// time, but not the goroutine that called Propose: guard any state that other
// goroutines read.
type StateMachine interface {
	// Apply applies one change, as given to Propose, and returns a result
	// for the proposer. It is called on every member, once per change, in log
	// order; a member that restarts without a snapshot replays every change
	// from the start. Changes the cluster makes for itself (members joining)
	// do not reach it.
	Apply(change []byte) ([]byte, error)

	// Snapshot returns the whole state, in any encoding Restore reads. The
	// slice must not change afterwards: it is written out after Snapshot
	// returns. An error skips this snapshot; Raft tries again later.
	Snapshot() ([]byte, error)

	// Restore replaces the whole state with one Snapshot returned, on this
	// member or another: at start, from Dir's latest snapshot, or when this
	// member is too far behind to catch up from the log. Changes after the
	// snapshot are then applied with Apply.
	Restore(snapshot []byte) error
}

// DefaultPort (9700) is the TCP port a member listens on unless
// [Config.Listen] says otherwise. Raft's own traffic, joining and proposing
// share it; open it between the members, and only to them.
const DefaultPort = 9700

// Config is a member's configuration. State is needed, and one of Secret,
// TLS and Insecure; the rest are optional.
type Config struct {
	// State is the state machine the cluster keeps.
	State StateMachine

	// Secret is the cluster's secret, the same on every member (NewSecret
	// makes one): members talk by mutual TLS with certificates made from it,
	// and only a machine with it can join. 16 characters or more.
	//
	// From it every member derives the same certificate authority (an
	// Ed25519 key from PBKDF2-SHA256 with 600,000 rounds, so a guessable
	// secret is at least slow to guess); each member makes its own key and a
	// certificate from that CA, valid a year and replaced 30 days before its
	// end. Nothing is written to disk. TLS 1.3 only.
	Secret string

	// Join is members to join through, as host:port - any of them, tried in
	// order; the leader is found from there. Ignored when Dir holds a member
	// already (a restart). Without it, this member starts a new
	// cluster of its own (unless Dir holds one already).
	Join []string

	// Listen is where this member listens, for Raft, joining and proposing,
	// as net.Listen takes it: ":9700" (every address, DefaultPort) unless
	// given. ":0" picks a free port; Node.Addr says which.
	Listen string

	// Advertise is the address other members reach this one at, host:port
	// or a host alone (Listen's port is then added). By default: Listen's
	// address if it names one; else the address this machine reaches the
	// first of Join from; else the one it reaches the internet from; else
	// 127.0.0.1, which only a one-machine cluster can use. Set it behind
	// NAT, or when the machine has several addresses.
	Advertise string

	// ID names this member in the cluster: "member-" and 6 random hex digits
	// unless given. With Dir it is kept there, and a restart is the same
	// member; a Dir that holds another ID than the one given is an error. Without Dir a restart
	// is a new member - it remembers no votes, so it must not pass for the
	// old one - and an ID given becomes its prefix (web1-4f2a9c).
	ID string

	// Dir keeps the log, the snapshots and the ID on disk, so the member
	// survives a restart with its state. "" keeps everything in memory: a
	// restarted member joins again and gets the state from the others.
	//
	// Start creates Dir (mode 0700) and writes: id (the member's ID, 0600),
	// raft.db (the log and votes, a bbolt database, 0600) and snapshots/
	// (the two latest). One process at a time: a second one waits 2 seconds
	// for raft.db and fails. Give each member its own Dir; never copy one to
	// another machine, which would make two members with one ID.
	Dir string

	// TLS replaces Secret with certificates of your own (go-net/ca issues
	// them): Certificates is this member's, RootCAs (or ClientCAs) the CA
	// every member's certificate is from. A member is any holder of a
	// certificate from that CA, whatever its name - unless ServerName is
	// set, and then every member's certificate must be for that name. Client
	// certificates are always required and checked. A MinVersion under TLS
	// 1.2 is raised to TLS 1.3. The config is cloned, not changed.
	TLS *tls.Config

	// Insecure runs with no TLS at all: anyone who can reach the port can
	// join, read every change, and propose. For a lab only.
	Insecure bool

	// Logger receives HashiCorp Raft's warnings and errors (elections, lost
	// members), at slog's Warn and Error levels; nil logs nothing.
	Logger *slog.Logger
}

// Member is a member of the cluster, as [Node.Members] reports it.
type Member struct {
	// ID is the member's ID ([Config.ID]).
	ID string

	// Addr is where the other members reach it, host:port ([Config.Advertise]).
	Addr string

	// Leader is true for the member this one believes leads.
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

// MaxChange (8 MiB, 8388608 bytes) is the largest change Propose takes;
// larger fails with [ErrTooLarge] before anything is sent. Raft sends every
// change to every member and keeps it in the log until a snapshot: keep
// changes small, and big data elsewhere.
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
