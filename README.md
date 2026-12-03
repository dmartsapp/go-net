# go-net

[![CI](https://github.com/dmartsapp/go-net/actions/workflows/ci.yaml/badge.svg)](https://github.com/dmartsapp/go-net/actions/workflows/ci.yaml)
[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/v3.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/v3)

Low-level networking for Go, without root wherever the system allows it. It is the library behind [shint](https://github.com/dmartsapp/shint).

This repository was **go-ping**. Its first package is still `ping`. More of shint's networking code is moving here: interfaces and routes, Wake-on-LAN, TCP and UDP checks, sockets, and sending from a chosen interface. Every package returns typed results, never prints, and can be stopped through a `context.Context`.

## Install

```bash
go get github.com/dmartsapp/go-net/v3@latest
```

Requires Go 1.27.1 or newer. v3.0.0 is not tagged yet: it comes out with shint v4.6.0.

## ping

```go
import "github.com/dmartsapp/go-net/v3/ping"

addrs, err := ping.Resolve(ctx, "example.com", "ip") // "ip4" or "ip6" for one family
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

- **The lookup is its own step.** Give `Resolve` a context with a deadline to limit the lookup. Or pass `Run` addresses you found yourself.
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

## Coming from go-ping v2

go-ping v2 is still at `github.com/dmartsapp/go-ping/v2` (tags `v2.0.x`), and keeps working through GitHub's redirect to this repository. To move to `ping`:

| go-ping v2 (`netutils`) | go-net v3 (`ping`) |
|---|---|
| `NewPinger(host)`, which looked the name up inside, with a fixed 5 s limit | `Resolve(ctx, host, network)`, then `Run(ctx, addrs...)` |
| `SetResolveTimeout`, `SetNetwork` (too late to take effect) | the context and network given to `Resolve` |
| `SetPingCount`, `SetReplyTimeoutInMS`, `SetPingDelayInMS`, `SetRandomizedPingDelay` | `Count`, `Timeout`, `Interval`, `Jitter` |
| `SetPayloadSizeInBytes` (clamped to 1448) | `Size` (up to `MaxSize`; `Run` refuses more) |
| `SetParallelPing` | gone: every round goes to every address at once |
| `PingAll()`, which could not be stopped | `Run(ctx, addrs...)` |
| `StreamLog()` (text lines) | `OnReply` (a `Reply` per request) |
| `MeasureStats()`, `Stats` | `Summarize(replies)`, `Stats` |
| `ICMPPacket` (millisecond Unix times, `ErrorEncountered` + `ErrorStr`) | `Reply` (`Sent` time, `RTT` duration, typed `Err`) |

## Versions

The module path is `github.com/dmartsapp/go-net/v3`. The repository keeps go-ping's tags, up to v2.0.1, so the new name carries on at v3. Go needs the `/v3` at the end of the path for that.
