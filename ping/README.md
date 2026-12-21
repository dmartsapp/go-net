# ping

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/ping.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/ping)

ICMP echo for Go, without root on the systems that allow it. Part of [go-net](https://github.com/dmartsapp/go-net); what [shint](https://github.com/dmartsapp/shint)'s `ping` command runs.

```bash
go get github.com/dmartsapp/go-net/ping@latest
```

```go
import "github.com/dmartsapp/go-net/ping"

p := &ping.Pinger{
	Count:   4,
	Timeout: 2 * time.Second,
	Size:    56,
	OnReply: func(r ping.Reply) { fmt.Println(r) },
}
replies, err := p.Run(ctx, addrs...) // addrs from go-net/dns's Lookup, or any other way
fmt.Println(ping.Summarize(replies))
```

Pinging 1.1.1.1 three times prints:

```text
1.1.1.1 seq=1 bytes=56 ttl=57 time=14.040ms
1.1.1.1 seq=2 bytes=56 ttl=57 time=15.531ms
1.1.1.1 seq=3 bytes=56 ttl=57 time=15.534ms
3 sent, 3 received, 0% loss, rtt min/avg/max/stddev 14.040/15.035/15.534/0.704 ms
```

- **`Run` can be stopped.** When its context ends (Ctrl+C, a deadline), `Run` returns at once with every request that had finished.
- **Requests go out on time,** one round every `Interval` to every address, whether or not earlier ones were answered, as `ping(8)` does. `Jitter` adds a random wait to each interval.
- **A negative `Interval` floods, as `ping -f`:** each round goes as soon as the one before is answered, and at most `FloodInterval` (10 ms) after it, so a fast host is pinged as fast as it answers without overrunning the system's socket buffers. (macOS limits ICMPv6 echo replies to a few hundred a second, even from `::1`, and FreeBSD all its echo replies, to `net.inet.icmp.icmplim` (200) a second, so a flood there loses some.)
- **When nothing can be sent, `Run` does not wait.** If no address can be pinged at all - no ICMP socket could be opened, or `Source` refused every one - each request ends at once with its error, instead of one interval apart.
- **Times are measured with the system's finest clock**, so a loopback ping shows `0.193ms`, not `0ms`.
- **`HopLimit`** sets the TTL / hop limit of the requests; **`Source`** picks the local address to send from for each destination (go-net/iface gives one from an interface).

## What a request ends with

| `Reply.Err` | Meaning |
|---|---|
| `nil` | An echo reply came back. `RTT`, `TTL` and `From` are set. |
| `ping.ErrNoReply` | Nothing came back within `Timeout`. |
| `*ping.ICMPError` | A router or the destination answered with an ICMP error: destination unreachable, time exceeded (out of hops), packet too big (with the `MTU`). `From` says who; `RTT` is the time to that answer. |
| `*ping.SocketError` | No ICMP socket could be opened for the address family (see below). `errors.Is` finds the system error in it. |
| anything else | The error `Source` returned, or the error sending failed with. |

## Systems and privileges

| System | Socket | Normal user | Reply TTL | ICMP errors | Tested |
|---|---|---|---|---|---|
| Linux, Android | ICMP datagram socket | yes, for the groups in `net.ipv4.ping_group_range` (most distributions allow all) | yes | yes (read from the socket's error queue) | Debian 13 (Linux 6.12); CI on Ubuntu |
| macOS, iOS | ICMP datagram socket | yes | yes | yes | macOS 27; CI on macOS |
| Windows | raw socket | yes: it needs no administrator there | no | where the system delivers them | CI on Windows Server, as administrator; not yet as a normal user |
| FreeBSD, NetBSD, OpenBSD, DragonFly | raw socket | **no**: they have no unprivileged ICMP socket, so only root can ping, as with their own `ping(8)` | yes | yes | FreeBSD 14.4, NetBSD 11.1 and OpenBSD 8.0, as root and as a normal user |
| Solaris, illumos, AIX | raw socket | **no**, as above | not on Solaris 11.4 ([#16](https://github.com/dmartsapp/go-net/issues/16)) | yes | Solaris 11.4 as root and as a normal user; OmniOS r151060 as a normal user |

When the datagram socket is refused, `Run` tries a raw socket, which works for a process that has the privilege (root, or `CAP_NET_RAW` on Linux). `Run` never asks for privileges. `Pinger.Raw` skips the datagram socket.

## Coming from go-ping v2

| go-ping v2 (`netutils`) | `ping` |
|---|---|
| `NewPinger(host)`, which looked the name up inside, with a fixed 5 s limit | look the name up first (go-net/dns's `Lookup`), then `Run(ctx, addrs...)` |
| `SetResolveTimeout`, `SetNetwork` (too late to take effect) | the context and network of the lookup |
| `SetPingCount`, `SetReplyTimeoutInMS`, `SetPingDelayInMS`, `SetRandomizedPingDelay` | `Count`, `Timeout`, `Interval`, `Jitter` |
| `SetPayloadSizeInBytes` (clamped to 1448) | `Size` (up to `MaxSize`; `Run` refuses more) |
| `SetParallelPing` | gone: every round goes to every address at once |
| `PingAll()`, which could not be stopped | `Run(ctx, addrs...)` |
| `StreamLog()` (text lines) | `OnReply` (a `Reply` per request) |
| `MeasureStats()`, `Stats` | `Summarize(replies)`, `Stats` |
| `ICMPPacket` (millisecond Unix times, `ErrorEncountered` + `ErrorStr`) | `Reply` (`Sent` time, `RTT` duration, typed `Err`) |
