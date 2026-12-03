# iface

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/iface.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/iface)

Finds a network interface and picks, from its own addresses, the one to send to each destination from. Part of [go-net](https://github.com/dmartsapp/go-net); how [shint](https://github.com/dmartsapp/shint)'s `--interface` works. The standard library is its only dependency.

```bash
go get github.com/dmartsapp/go-net/iface@latest
```

```go
import "github.com/dmartsapp/go-net/iface"

ifc, err := iface.Find("en0") // or "Ethernet 2", or one of this machine's addresses
if err != nil {
	return err // *iface.NotFoundError lists the interfaces there are
}
p := &ping.Pinger{Count: 4, Source: ifc.SourceFor}   // go-net/ping
c := &telnet.Checker{Source: ifc.SourceFor}          // go-net/telnet
r := &dns.Resolver{Source: ifc.SourceFor}            // go-net/dns
```

`SourceFor` picks one of the interface's addresses for each destination: one of the same family, and a link-local IPv6 address for a link-local destination. Binding the source address is the portable way to send from an interface, and needs no privileges (binding a device by name does on some systems). On Solaris and illumos an interface includes its logical interfaces (`net0:1`, ...).
