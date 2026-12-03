# go-net

[![CI](https://github.com/dmartsapp/go-net/actions/workflows/ci.yaml/badge.svg)](https://github.com/dmartsapp/go-net/actions/workflows/ci.yaml)
[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/v3.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/v3)

Low-level networking for Go, without root wherever the system allows it. It is the library behind [shint](https://github.com/dmartsapp/shint).

This repository was **go-ping**. It now holds the networking underneath shint's commands, as packages any Go program can use. Every package returns typed results, never prints, and can be stopped through a `context.Context`.

| Package | What it does | Behind shint's |
|---|---|---|
| [`ping`](#ping) | ICMP echo: replies, timeouts and ICMP errors per request, statistics | `ping` |
| [`tcp`](#tcp) | TCP port checks: open, closed, filtered or unreachable, and how long it took | `telnet`, `nmap` |
| [`dns`](#dns) | Lookups through the system's resolver, both ways (addresses, PTR names); direct queries to DNS servers like `dig`; a name's zone and name servers | `dns`, `rdns`, the lookup before every check |
| [`source`](#source) | Sending from a chosen interface or address, picked per destination | `--interface` |

More comes later: interfaces and routes, Wake-on-LAN, UDP checks, sockets.

## Install

```bash
go get github.com/dmartsapp/go-net/v3@latest
```

Requires Go 1.27.1 or newer. v3.0.0 is not tagged yet: it comes out with shint v4.6.0.

## ping

```go
import (
	"github.com/dmartsapp/go-net/v3/dns"
	"github.com/dmartsapp/go-net/v3/ping"
)

addrs, err := dns.Lookup(ctx, "example.com", "ip") // "ip4" or "ip6" for one family
if err != nil {
	return err
}
p := &ping.Pinger{
	Count:   4,
	Timeout: 2 * time.Second,
	Size:    56,
	OnReply: func(r ping.Reply) { fmt.Println(r) },
}
replies, err := p.Run(ctx, addrs...) // ends early, with what finished, when ctx does
fmt.Println(ping.Summarize(replies))
```

Pinging 1.1.1.1 three times prints:

```text
1.1.1.1 seq=1 bytes=56 ttl=57 time=14.040ms
1.1.1.1 seq=2 bytes=56 ttl=57 time=15.531ms
1.1.1.1 seq=3 bytes=56 ttl=57 time=15.534ms
3 sent, 3 received, 0% loss, rtt min/avg/max/stddev 14.040/15.035/15.534/0.704 ms
```

- **The lookup is its own step.** `Run` takes addresses. Look the name up with `dns.Lookup`, giving it a context with a deadline to limit the lookup, or find the addresses any other way.
- **`Run` can be stopped.** When its context ends (Ctrl+C, a deadline), `Run` returns at once with every request that had finished, so statistics can still be printed.
- **Requests go out on time,** one round every `Interval` to every address, whether or not earlier requests were answered, as `ping(8)` does. `Jitter` adds a random wait to each interval.
- **Times are `time.Duration`s from the system's finest clock** (the performance counter on Windows), so a loopback ping shows `0.193ms`, not `0ms`.
- **`HopLimit`** sets the TTL / hop limit of the requests, and **`Source`** picks the local address to send from for each destination.
- [`examples/ping`](examples/ping/main.go) is a small `ping(8)` built on the package: `go run ./examples/ping -c 4 example.com`.

### What a request ends with

Every request ends as one `Reply`. Its `Err` says how:

| `Reply.Err` | Meaning |
|---|---|
| `nil` | An echo reply came back. `RTT`, `TTL` and `From` are set. |
| `ping.ErrNoReply` | Nothing came back within `Timeout`. |
| `*ping.ICMPError` | A router or the destination answered with an ICMP error: destination unreachable, time exceeded (out of hops), packet too big (with the `MTU`). `From` says who; `RTT` is the time to that answer. |
| `*ping.SocketError` | No ICMP socket could be opened for the address family (see below). `errors.Is` finds the system error in it. |
| anything else | The error `Source` returned, or the error sending failed with. |

### Systems and privileges

| System | Socket | Normal user | Reply TTL | ICMP errors | Tested |
|---|---|---|---|---|---|
| Linux, Android | ICMP datagram socket | yes, for the groups in `net.ipv4.ping_group_range` (most distributions allow all) | yes | yes (read from the socket's error queue) | Debian 13 (Linux 6.12); CI on Ubuntu |
| macOS, iOS | ICMP datagram socket | yes | yes | yes | macOS 27; CI on macOS |
| Windows | raw socket | yes: it needs no administrator there | no | where the system delivers them | CI on Windows Server, as administrator; not yet as a normal user (v2 ran for one on Windows 10) |
| FreeBSD, NetBSD, OpenBSD, DragonFly, Solaris, illumos, AIX | raw socket | **no**: they have no unprivileged ICMP socket, so only root can ping, as with their own `ping(8)` | yes | yes | not yet with v3 |

When the datagram socket is refused, `Run` tries a raw socket. That works for a process that has the privilege (root, or `CAP_NET_RAW` on Linux). `Run` never asks for privileges. `Pinger.Raw` skips the datagram socket.

## tcp

```go
import "github.com/dmartsapp/go-net/v3/tcp"

c := &tcp.Checker{Timeout: 3 * time.Second}
for _, a := range addrs { // from dns.Lookup
	r := c.Check(ctx, netip.AddrPortFrom(a, 443))
	fmt.Println(r) // r.State() is Open, Closed, Filtered, Unreachable or Failed
}
```

```text
172.66.147.243:443 open in 14.191ms
127.0.0.1:1 closed after 0.527ms: dial tcp4 127.0.0.1:1: connect: connection refused
192.0.2.1:443 filtered after 501.158ms: dial tcp4 192.0.2.1:443: i/o timeout
192.168.1.250:22 unreachable after 3073.401ms: dial tcp4 192.168.1.250:22: connect: no route to host
```

A check opens a connection and closes it straight away. `Result.State()` says what it found, in nmap's terms:

- **open:** something listens.
- **closed:** the host refused the connection; it is up and nothing listens.
- **filtered:** nothing came back in time; a firewall drops it, or the host is down.
- **unreachable:** there is no way to the host.
- **failed:** anything else.

`Source` picks the address to connect from. [`examples/tcpcheck`](examples/tcpcheck/main.go): `go run ./examples/tcpcheck -c 3 example.com 443`.

## dns

Through the system's resolver, as every program on the machine looks names up (hosts file, search domains, the configured servers):

```go
import "github.com/dmartsapp/go-net/v3/dns"

addrs, err := dns.Lookup(ctx, "example.com", "ip")             // []netip.Addr
names, err := dns.Reverse(ctx, netip.MustParseAddr("1.1.1.1")) // ["one.one.one.one."]
```

An address without a PTR record is an error (`*net.DNSError`, `IsNotFound`), not an empty success. A `dns.Resolver` with a `Source` sends its queries from that address.

Directly to DNS servers, as `dig` does, with the whole answer:

```go
c := &dns.Client{Servers: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}} // nil: the system's servers
a, err := c.Query(ctx, "example.com", dnsmessage.TypeMX)
if err != nil {
	return err // no server answered (*dns.NoAnswerError), or ctx ended
}
fmt.Println(dns.RCodeName(a.Msg.RCode), a.Server, a.Transport, a.Took, dns.Flags(a.Msg.Header))
for _, r := range dns.Records(a.Msg.Answers) {
	fmt.Println(r.Name, r.TTL, r.Type, r.Data)
}
if err := a.Err(); err != nil { // NXDOMAIN, SERVFAIL, or no records of the type asked
	fmt.Println(err)
}
```

- Questions go over UDP, and again over TCP when the answer is truncated. `TCP` asks over TCP only.
- EDNS0 is announced, and a server that rejects it is asked again without it.
- Servers are asked in order; the ones that do not answer are listed in `Answer.Skipped`, with why.
- A UDP reply that does not answer the question (wrong ID, another question, a forged packet) is ignored, not believed.
- `Network` keeps to IPv4 or IPv6 servers, `NoRecurse` clears the recursion bit, and `Source` picks the address to send from.

`Client.FindZone` finds the zone a name belongs to and its name servers. `SystemServers`, `HostsFile`, `ReverseName`, `NormalizeName`, `ParseServer` and `ParseType` are there too. [`examples/dig`](examples/dig/main.go): `go run ./examples/dig example.com MX @1.1.1.1`, `-x 1.1.1.1`, `-zone www.example.com`.

## source

```go
import "github.com/dmartsapp/go-net/v3/source"

from, err := source.Interface("en0") // or "Ethernet 2", or one of this machine's addresses
if err != nil {
	return err // *source.NoInterfaceError lists the interfaces there are
}
p := &ping.Pinger{Count: 4, Source: from.For}
c := &tcp.Checker{Source: from.For}
r := &dns.Resolver{Source: from.For}
```

`For` picks one of the interface's addresses for each destination: one of the same family, and a link-local IPv6 address for a link-local destination. Binding the source address is the portable way to send from an interface, and needs no privileges. On Solaris and illumos an interface includes its logical interfaces (`net0:1`, ...).

## Coming from go-ping v2

go-ping v2 is still at `github.com/dmartsapp/go-ping/v2` (tags `v2.0.x`), and keeps working through GitHub's redirect to this repository. To move to `ping`:

| go-ping v2 (`netutils`) | go-net v3 (`ping`) |
|---|---|
| `NewPinger(host)`, which looked the name up inside, with a fixed 5 s limit | `dns.Lookup(ctx, host, network)`, then `Run(ctx, addrs...)` |
| `SetResolveTimeout`, `SetNetwork` (too late to take effect) | the context and network given to `dns.Lookup` |
| `SetPingCount`, `SetReplyTimeoutInMS`, `SetPingDelayInMS`, `SetRandomizedPingDelay` | `Count`, `Timeout`, `Interval`, `Jitter` |
| `SetPayloadSizeInBytes` (clamped to 1448) | `Size` (up to `MaxSize`; `Run` refuses more) |
| `SetParallelPing` | gone: every round goes to every address at once |
| `PingAll()`, which could not be stopped | `Run(ctx, addrs...)` |
| `StreamLog()` (text lines) | `OnReply` (a `Reply` per request) |
| `MeasureStats()`, `Stats` | `Summarize(replies)`, `Stats` |
| `ICMPPacket` (millisecond Unix times, `ErrorEncountered` + `ErrorStr`) | `Reply` (`Sent` time, `RTT` duration, typed `Err`) |

## Versions

The module path is `github.com/dmartsapp/go-net/v3`. The repository keeps go-ping's tags, up to v2.0.1, so the new name carries on at v3. Go needs the `/v3` at the end of the path for that.
