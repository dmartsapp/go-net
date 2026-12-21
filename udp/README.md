# udp

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/udp.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/udp)

Probes UDP ports: sends a datagram, and reports whether anything came back, what, and how long it took. Part of [go-net](https://github.com/dmartsapp/go-net); what [shint](https://github.com/dmartsapp/shint)'s `udp` command runs. The standard library is its only dependency.

```bash
go get github.com/dmartsapp/go-net/udp@latest
```

```go
import "github.com/dmartsapp/go-net/udp"

query, _ := udp.ParseHex("00 00 01 00 00 01 00 00 00 00 00 00 00 00 01 00 01") // a DNS question
p := &udp.Prober{
	Payload:  query, // nil: Size bytes of filler
	Count:    3,
	Timeout:  2 * time.Second,
	OnResult: func(r udp.Result) { fmt.Println(r) },
}
results, err := p.Run(ctx, netip.MustParseAddrPort("1.1.1.1:53"))
fmt.Println(udp.Summarize(results))
```

UDP has no handshake, so a probe tells three things apart, as a UDP port scanner does:

- **open:** a reply came back; `Result.Reply` holds it.
- **closed:** the host answered with an ICMP "port unreachable": nothing listens. On every system, Windows included from v0.3.2; before, Go turned the report off there and a closed port showed as open|filtered.
- **open|filtered:** nothing came back in time. Many UDP services ignore input they do not understand, so this cannot be told from a firewall dropping the datagram.

A probe that could not be made at all is **failed**, with `Result.Err` saying why.

Runs work as in go-net's other modules: probes start on time (or, with `FromEnd`, one at a time, each `Interval` after the previous one finished), `MaxInFlight` caps how many wait at once, Ctrl+C returns what finished, and `Source` picks the address to send from (go-net/iface gives one from an interface). `ParseHex` reads a payload written as hex digits, spaces and colons allowed.
