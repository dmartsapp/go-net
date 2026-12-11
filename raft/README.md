# raft

```go
import "github.com/dmartsapp/go-net/raft"
```

A state machine kept the same on several machines. The members agree, by the Raft consensus protocol, on every change before any of them applies it. Changes go through the leader, and a member that is not the leader passes them on. A cluster of 3 keeps working with 1 member down; a cluster of 5, with 2 down.

It wraps [HashiCorp's Raft](https://github.com/hashicorp/raft) with what a program would otherwise write around it:

- one port for Raft, for joining and for proposing;
- mutual TLS between members, made from a shared secret alone;
- changes forwarded to the leader from any member;
- members that come back after a restart replacing their old selves.

It needs no privileges.

## The state machine

Yours: anything with these three methods.

```go
type StateMachine interface {
	Apply(change []byte) ([]byte, error) // every member, every change, in the same order
	Snapshot() ([]byte, error)           // the whole state, to start new members from
	Restore(snapshot []byte) error       // replace the state with a snapshot
}
```

`Apply` must be deterministic. Given the same changes in the same order, every member must end in the same state and return the same results. So keep clocks, random numbers and outside reads out of it, and put such values in the change itself. An error from `Apply` is a result like any other: the change stays in the log, and every member gets the same error. `Snapshot` is never called at the same time as `Apply`.

## A cluster

The state machine and the secret are all it needs.

```go
secret := raft.NewSecret() // once, for the whole cluster: 43 characters; keep it like a password

// The first machine: no Join, so it starts the cluster.
node, err := raft.Start(ctx, raft.Config{State: kv, Secret: secret})

// Every other machine: join through any member; the leader is found from there.
node, err := raft.Start(ctx, raft.Config{State: kv, Secret: secret, Join: []string{"10.0.0.1:9700"}})

// Any member, leader or not:
result, err := node.Propose(ctx, []byte(`set color blue`)) // what Apply returned on the leader
```

`Start` returns once the member is in: it has started the cluster, or a member has let it join. With `Join`, it keeps trying until `ctx` is done.

| `Config` | Default |
| --- | --- |
| `State` | needed |
| `Secret` | needed, unless `TLS` or `Insecure` is given: 16 characters or more |
| `Join` | none: this member starts a new cluster (unless `Dir` holds one already) |
| `Listen` | `:9700`, every address |
| `Advertise` | `Listen`'s address if it names one; else the address this machine reaches the first of `Join` from; else the one it reaches the internet from |
| `ID` | random. With `Dir`, kept there. Without `Dir`, an ID given becomes a prefix (`web1-4f2a9c`), as each start is a new member |
| `Dir` | memory only: a restarted member joins again and gets the state from the others |
| `TLS` | certificates from `Secret` |
| `Insecure` | false |
| `Logger` | nothing logged |

## The node

```go
result, err := node.Propose(ctx, change) // to the leader from anywhere; waits through an election until ctx is done
id, addr := node.Leader()                // "" while there is none
id, addr, err := node.WaitLeader(ctx)
node.IsLeader()
for lead := range node.Leadership() {    // true when this member becomes the leader, false when it stops
	...
}
members, err := node.Members()           // ID, Addr, Leader
err = node.Remove(ctx, id)               // a member gone for good: it no longer counts towards the majority
err = node.Leave(ctx)                    // this member out of the cluster, then closed
err = node.Close()                       // stopped, still a member: the others count it as down
node.ID(); node.Addr()
```

A member's own state can trail the leader by a moment. To read what the whole cluster has agreed, read through `Propose`: a change that reads.

A change is at most `MaxChange` (8 MiB). Raft sends every change to every member, so keep changes small and keep big data elsewhere.

## Security

**`Secret`.** Every member derives the same certificate authority from the secret:

- an Ed25519 key, from PBKDF2-SHA256 with 600,000 rounds, with a fixed certificate;
- each member then makes its own Ed25519 key and a one-year certificate, signed by that CA and renewed on its own;
- members talk over TLS 1.3 only, and both sides show their certificates.

A machine without the secret can neither join nor listen in. The handshake shows the CA's public key, which is why the derivation is slow: a guessable secret at least takes long to guess. `NewSecret` makes a secret no one can guess (32 random bytes).

**`TLS`.** Certificates of your own, for example from go-net's CA:

- `Certificates` holds this member's certificate;
- `RootCAs` (or `ClientCAs`) holds the CA that every member's certificate comes from.

Any holder of a certificate from that CA is a member, whatever its name. If `ServerName` is set, every member's certificate must be for that name.

**`Insecure`.** No TLS at all: anyone who reaches the port can join, read every change and propose. For a lab only.

## Restarts

**With `Dir`**, a member keeps its log, snapshots and ID on disk (`raft.db`, `snapshots/`, `id`). After a restart it is the same member, with its state, and needs no `Join`.

**Without `Dir`**, everything is in memory. A restarted member is a new member: it remembers no votes, so it must not pass for the old one. When it joins from the same address, the leader removes its former self first, so a cluster of 3 stays a cluster of 3.

## Example

[examples/raft](../examples/raft) is a key-value store:

```bash
go run ./raft secret
go run ./raft member -secret S                         # then: set color blue, get color, members, leader, leave
go run ./raft member -secret S -join 10.0.0.1:9700
go run ./raft demo                                     # three members in one process, a failover
bash check-raft.sh                                     # three member processes, driven through their input
```

## Tests

`go test ./...` runs as any user. The tests start clusters on loopback:

- a 3-member cluster, proposing from every member;
- failover and removal;
- an in-memory restart replacing its old self;
- a restart from `Dir`;
- refusals for a wrong secret, for no TLS, and for a certificate from another CA;
- the on-disk log store.
