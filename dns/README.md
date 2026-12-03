# dns

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/dns.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/dns)

DNS lookups for Go, both ways, and questions to DNS servers directly. Part of [go-net](https://github.com/dmartsapp/go-net); what [shint](https://github.com/dmartsapp/shint)'s `dns` and `rdns` commands run, and the lookup before every other check.

```bash
go get github.com/dmartsapp/go-net/dns@latest
```

## Through the system's resolver

As every program on the machine looks names up: hosts file, search domains, the configured servers.

```go
import "github.com/dmartsapp/go-net/dns"

addrs, err := dns.Lookup(ctx, "example.com", "ip")             // []netip.Addr; "ip4" or "ip6" for one family
names, err := dns.Reverse(ctx, netip.MustParseAddr("1.1.1.1")) // ["one.one.one.one."]
```

An address without a PTR record is an error (`*net.DNSError` with `IsNotFound`), not an empty success. A `dns.Resolver` with a `Source` sends its queries from the address `Source` picks.

## Reverse lookups, in runs

What `rdns` does: `Count` lookups of each address, one at a time, each reported as it finishes, with the name asked for and how long it took.

```go
r := &dns.Reverser{
	Count:    3,
	Timeout:  2 * time.Second,
	OnResult: func(res dns.ReverseResult) { fmt.Println(res) },
}
results, err := r.Run(ctx, addrs...) // ends early, with what finished, when ctx does
fmt.Println(dns.SummarizeReverse(results))
```

```text
1.1.1.1 (1.1.1.1.in-addr.arpa.) [one.one.one.one.] in 26.738ms
```

By default it asks the system's resolver (`Resolver`, with its `Source`). Give it a `Client` to ask DNS servers for the PTR records directly (`dig -x @server`); records reached through a CNAME (classless delegation) count.

## Directly to DNS servers

As `dig` does, with the whole answer:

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
if err := a.Err(); err != nil { // NXDOMAIN, SERVFAIL, or no records of the type asked for
	fmt.Println(err)
}
```

- Questions go over UDP, and again over TCP when the answer is truncated; `TCP` asks over TCP only.
- EDNS0 is announced, and a server that rejects it is asked again without it.
- Servers are asked in order; those that do not answer are listed in `Answer.Skipped`, with why.
- A UDP reply that does not answer the question (wrong ID, another question, a forged packet) is ignored, not believed.
- `Network` keeps to IPv4 or IPv6 servers, `NoRecurse` clears the recursion bit, `Source` picks the address to send from.

`Client.FindZone` finds the zone a name belongs to and its name servers. `SystemServers`, `HostsFile`, `HostsAnswer`, `ReverseName`, `NormalizeName`, `ParseServer` and `ParseType` are there too.
