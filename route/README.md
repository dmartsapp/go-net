# route

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/route.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/route)

Reads this machine's routing table on Linux, macOS, the BSDs and Windows, as any user. It answers which route carries traffic to an address, which gateway an interface sends through, and where the system itself would send from. It sends nothing. On Linux it also adds, replaces and removes routes. Part of [go-net](https://github.com/dmartsapp/go-net); what [shint](https://github.com/dmartsapp/shint)'s `ip route` reads. Depends on go-net's [netlink](../netlink) and `golang.org/x/net`, `x/sys`.

```bash
go get github.com/dmartsapp/go-net/route@latest
```

## Privileges

Functions that end in **`AsRoot`** need root (CAP_NET_ADMIN), and they are the only ones that do. On systems other than Linux they return an error that wraps `errors.ErrUnsupported`.

| Function | Needs | Linux | macOS, BSDs | Windows |
|---|---|---|---|---|
| `Table` | any user | ✓ (`/proc`) | ✓ (routing socket) | ✓ (`GetIpForwardTable2`) |
| `Match`, `Gateway` | nothing: they work on a table | ✓ | ✓ | ✓ |
| `Via` | any user | ✓ | ✓ | ✓ |
| `AddAsRoot`, `ReplaceAsRoot`, `DeleteAsRoot` | root | ✓ | unsupported | unsupported |

## Reading

```go
import "github.com/dmartsapp/go-net/route"

table, err := route.Table()
for _, r := range table {
	fmt.Println(r.Prefix, r.Gateway, r.Interface, r.Metric)
}

r, ok := route.Match(table, netip.MustParseAddr("1.1.1.1"), "")      // the route traffic to 1.1.1.1 takes
r, ok = route.Match(table, netip.MustParseAddr("1.1.1.1"), "eth0")   // among eth0's routes only
gw, ok := route.Gateway(table, "eth0", false)                        // eth0's IPv4 gateway; true for IPv6

name, src, err := route.Via(netip.MustParseAddr("2606:4700:4700::1111")) // the interface and source address the system would use
```

A `Route` has its `Prefix` (masked; `/0` for a default route, see `Default`), its `Gateway` (not valid for a network reached directly), the `Interface` it leaves by, its `Metric` (`HasMetric`: macOS and the BSDs report none), `Scoped` (macOS: only for traffic bound to that interface), and `Reject` (unreachable or blackhole).

- **`Match`** works as the kernel does. It takes the longest prefix that contains the address, unscoped before scoped, then the lower metric. A route on another interface is never taken when an interface is given.
- **`Gateway`** gives the interface's default route's gateway, or else the first route on it that has one, by metric.
- **`Via`** connects a UDP socket, which sends nothing, and reads back what the system chose.

On Linux, `Table` reads the calling thread's network namespace (`/proc/thread-self/net`), so it is right for a goroutine that has entered another namespace.

## Changing (Linux, root)

```go
err := route.AddAsRoot(route.Route{
	Prefix:    netip.MustParsePrefix("10.99.0.0/16"),
	Gateway:   netip.MustParseAddr("192.0.2.254"), // or leave it out: on the link
	Interface: "eth0",                             // or leave it out: the kernel finds it
	Metric:    50, HasMetric: true,
})
// syscall.EEXIST if it is there

err = route.AddAsRoot(route.Route{Prefix: netip.MustParsePrefix("10.66.0.0/16"), Reject: true}) // unreachable

err = route.ReplaceAsRoot(r) // adds, or replaces the route to the same prefix and metric
err = route.DeleteAsRoot(r)  // syscall.ESRCH if there is none
```

Routes go into the main table as static routes (`proto static`), as `ip route add` puts them. A link-local IPv6 gateway's zone names the interface when `Interface` is empty.

## Tests

`go test ./...` runs as any user on every system. On Linux the tests that change routes run in a network namespace of their own, so this machine's network is not touched: `unshare -r -n go test ./...` as any user, or `sudo go test ./...`.
