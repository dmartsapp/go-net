# go-net

[![CI](https://github.com/dmartsapp/go-net/actions/workflows/ci.yaml/badge.svg)](https://github.com/dmartsapp/go-net/actions/workflows/ci.yaml)

Networking checks for Go programs, without root wherever the system allows it. They are what [shint](https://github.com/dmartsapp/shint)'s commands run underneath.

Each directory is a **Go module of its own**: import only the one you need. Each is versioned on its own, and none depends on another.

| Module | Import path | What it does | Behind shint's | Depends on |
|---|---|---|---|---|
| [ping](ping) | `github.com/dmartsapp/go-net/ping` | ICMP echo: each request's reply, timeout or ICMP error (unreachable, out of hops, too big), statistics | `ping` | `golang.org/x/net`, `x/sys` |
| [telnet](telnet) | `github.com/dmartsapp/go-net/telnet` | TCP port checks: open, closed, filtered or unreachable, how long the connection took, runs of attempts, statistics | `telnet` | the standard library only |
| [udp](udp) | `github.com/dmartsapp/go-net/udp` | UDP probes: a reply (open), port unreachable (closed) or silence (open\|filtered), what came back, runs, statistics | `udp` | the standard library only |
| [web](web) | `github.com/dmartsapp/go-net/web` | HTTP and HTTPS checks: status, headers, body, bytes on the wire, where the time went per hop (DNS, connect, TLS, wait, download), redirects, runs, statistics | `web` | the standard library only |
| [dns](dns) | `github.com/dmartsapp/go-net/dns` | Lookups both ways through the system's resolver (a name's addresses; an address's names, once or in runs); questions to DNS servers directly, as `dig` asks; a name's zone and name servers | `dns`, `rdns`, the lookup before every check | `golang.org/x/net` |
| [iface](iface) | `github.com/dmartsapp/go-net/iface` | Finding an interface, and picking from its addresses the one to send to each destination from | `--interface` | the standard library only |

More modules come as shint's other commands move here: Wake-on-LAN, NTP, TLS certificates, routes and neighbours, sockets.

```bash
go get github.com/dmartsapp/go-net/ping@latest
```

Requires Go 1.27.5 or newer. Every module is at **v0.2.0**: ready to use, with an API that may still change until v1.0.0, which comes once shint has shipped on them.

## How every module works

- **Typed results, no printing.** Every request or attempt ends as a value: what came back, how long it took, and when it failed, an error you can tell apart with `errors.Is` and `errors.As`.
- **A context ends anything.** Cancel it (Ctrl+C) or give it a deadline. A run then returns at once with what had finished, so a caller can still print statistics.
- **Addresses, not names.** Checks take `netip.Addr` and `netip.AddrPort`. Look a name up first (`dns.Lookup`, or any other way): the lookup gets its own time limit, the address family is chosen there, and every address of a name is checked on its own.
- **`Source` picks the address to send from**, per destination: a `func(dst netip.Addr) (netip.Addr, error)`, which `iface.Interface.SourceFor` provides.
- **The zero value is ready to use**, and a settings struct can be shared by goroutines.
- **Times come from the system's finest clock** (the performance counter on Windows, where Go's own clock is too coarse for a round trip on the same network).

Together:

```go
addrs, err := dns.Lookup(ctx, "example.com", "ip") // go-net/dns
if err != nil {
	return err
}
ifc, err := iface.Find("en0") // go-net/iface
if err != nil {
	return err
}

p := &ping.Pinger{Count: 4, Source: ifc.SourceFor} // go-net/ping
replies, err := p.Run(ctx, addrs...)
fmt.Println(ping.Summarize(replies))

c := &telnet.Checker{Count: 4, Source: ifc.SourceFor} // go-net/telnet
results, err := c.Run(ctx, netip.AddrPortFrom(addrs[0], 443))
fmt.Println(telnet.Summarize(results))
```

## Examples

[examples](examples) is a module of small programs built on the others, to show their use and to try them on a system. From a checkout:

```bash
cd examples
go run ./ping -c 4 example.com
go run ./telnet -c 3 example.com 443
go run ./udp -hex "00 00 01 00 00 01 00 00 00 00 00 00 00 00 01 00 01" 1.1.1.1 53
go run ./web -c 3 -timing https://example.com/
go run ./dig example.com MX @1.1.1.1
go run ./dig -x -c 3 1.1.1.1
```

## Versions

Each module is tagged on its own, with its directory in front: `ping/v0.2.0`, `dns/v0.2.0`, and so on; `go get github.com/dmartsapp/go-net/ping@latest` picks the newest. The repository's plain tags (`v0.9.0` to `v2.0.1`) are go-ping's.

- **v0.2.0** (all modules): `FromEnd` on `telnet`, `udp` and `web` runs - one attempt at a time, the interval timed from the end of the previous one; a negative `ping` `Interval` floods as `ping -f` (each round once the last is answered, at most `FloodInterval` later), and the ping loop reads replies before sending, so a burst to a fast host loses nothing; Go 1.27.5 and `golang.org/x/net` v0.64.0, for the Go 1.27.4 standard library's security fixes. `dns` and `iface` change only in those versions. This is the version shint v4.5.0 is built on.
- **v0.1.0** (all modules): the first release of the modules.

## Coming from go-ping

This repository was **go-ping**. go-ping v2 is still at `github.com/dmartsapp/go-ping/v2` (tags `v2.0.x`) and keeps working through GitHub's redirect. Its successor is the [ping](ping) module; [ping/README.md](ping/README.md) maps the v2 API to the new one.

## Working on it

`make check` builds, vets, tests (with the race detector) and lints every module, each on its own. `go.work` ties the modules together for an editor opened at the root; CI and the Makefile set `GOWORK=off`, so each module is tested as the people who use it get it.
