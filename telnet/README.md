# telnet

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/telnet.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/telnet)

Checks whether TCP ports accept connections, as `telnet host port` shows, how long the connection took, and when it fails, why. Part of [go-net](https://github.com/dmartsapp/go-net); what [shint](https://github.com/dmartsapp/shint)'s `telnet` command runs. The standard library is its only dependency.

```bash
go get github.com/dmartsapp/go-net/telnet@latest
```

One attempt:

```go
import "github.com/dmartsapp/go-net/telnet"

r := (&telnet.Checker{Timeout: 3 * time.Second}).Check(ctx, netip.MustParseAddrPort("192.0.2.10:443"))
fmt.Println(r) // 192.0.2.10:443 open in 12.345ms
```

A run: `Count` attempts to each destination, one starting every `Interval`, each reported as it finishes:

```go
c := &telnet.Checker{
	Count:    3,
	Interval: time.Second,
	Timeout:  3 * time.Second,
	OnResult: func(r telnet.Result) { fmt.Println(r) },
}
results, err := c.Run(ctx, dsts...) // netip.AddrPort: each address of a name, with the port
fmt.Println(telnet.Summarize(results))
```

Run twice against every address of example.com, port 443, it prints:

```text
[2606:4700:10::ac42:93f3]:443 open in 14.537ms
[2606:4700:10::6814:179a]:443 open in 13.889ms
172.66.147.243:443 open in 18.738ms
104.20.23.154:443 open in 14.877ms
[2606:4700:10::ac42:93f3]:443 open in 14.624ms
[2606:4700:10::6814:179a]:443 open in 14.835ms
172.66.147.243:443 open in 14.906ms
104.20.23.154:443 open in 15.086ms
8 attempts, 8 open, 0 failed, connect min/avg/max/stddev 13.889/15.186/18.738/1.385 ms
```

An attempt that fails says how:

```text
127.0.0.1:1 closed after 0.515ms: dial tcp4 127.0.0.1:1: connect: connection refused
192.0.2.1:443 filtered after 501.644ms: dial tcp4 192.0.2.1:443: i/o timeout
192.168.1.250:22 unreachable after 3073.401ms: dial tcp4 192.168.1.250:22: connect: no route to host
```

- **`Result.State()`** says what an attempt found, in nmap's terms: **open** (something listens), **closed** (the host refused: it is up and nothing listens), **filtered** (nothing came back in time: a firewall drops it, or the host is down), **unreachable** (there is no way to the host), **failed** (anything else).
- **Attempts start on time,** whether or not earlier ones have finished; `MaxInFlight` caps how many wait at once. `Jitter` adds a random wait to each interval.
- **`FromEnd`: one at a time.** Each attempt starts `Interval` after the previous one finished, and none overlap.
- **`Run` can be stopped.** When its context ends, it returns at once with the attempts that had finished; the ones it cut off are left out, as they neither succeeded nor failed.
- **`Source`** picks the local address to connect from for each destination (go-net/iface gives one from an interface).
