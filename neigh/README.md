# neigh

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/neigh.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/neigh)

The neighbour table (ARP for IPv4, NDP for IPv6) on Linux, macOS, the BSDs and Windows, as any user. On Linux it also pins entries, announces addresses and probes the link for who has one. Part of [go-net](https://github.com/dmartsapp/go-net). It is what [shint](https://github.com/dmartsapp/shint)'s `ip arp` reads, and how [theLB](https://github.com/dmartsapp/thelb) claims its VIPs and checks no one else has them. Depends on go-net's [netlink](../netlink) and `golang.org/x/net`, `x/sys`.

```bash
go get github.com/dmartsapp/go-net/neigh@latest
```

## Privileges

Functions that end in **`AsRoot`** need root, and they are the only ones that do: CAP_NET_ADMIN to change the table, CAP_NET_RAW to send ARP and neighbour discovery. On systems other than Linux they return an error that wraps `errors.ErrUnsupported`.

| Function | Needs | Linux | macOS, BSDs | Windows |
|---|---|---|---|---|
| `Table`, `Lookup` | any user | ✓ | ✓ (no state) | ✓ |
| `Resolve` | any user | ✓ | ✓ | ✓ |
| `PinAsRoot`, `UnpinAsRoot` | root | ✓ | unsupported | unsupported |
| `AnnounceAsRoot` | root | ✓ | unsupported | unsupported |
| `ProbeAsRoot`, `ProbeAllAsRoot` | root | ✓ | unsupported | unsupported |

To find out whether an address is in use without root, use `Resolve`. The system resolves the address as it would for any traffic, and the entry it learns is the answer.

## Reading

```go
import "github.com/dmartsapp/go-net/neigh"

table, err := neigh.Table()
for _, n := range table {
	fmt.Println(n.Addr, n.MAC, n.Interface, n.State, n.Router)
}

ifc, _ := net.InterfaceByName("eth0")
n, ok, err := neigh.Lookup(ifc.Index, netip.MustParseAddr("192.168.1.1"))
```

A `Neighbour` has its `Addr` (a link-local IPv6 address carries its interface as zone), its `MAC` (`nil` while unresolved or failed), the interface's `Index` and name (`Interface`), its `State`, and `Router` (an IPv6 neighbour that announced itself as a router).

`State` holds Linux's NUD bits: `Incomplete`, `Reachable`, `Stale`, `Delay`, `Probing`, `Failed`, `NoARP`, `Permanent`. Windows's states are mapped onto them, and macOS and the BSDs report none (0). `State.String()` names the bits as `ip neigh` does, and `State.Usable()` says the entry can be sent to (neither failed nor still resolving).

`Table` leaves out entries that are not neighbours (NOARP ones such as loopback and multicast, broadcast, and on FreeBSD this machine's own addresses). On Linux, `Lookup` finds any entry, including those.

## Resolving (any user)

```go
n, ok, err := neigh.Resolve(netip.MustParseAddr("192.168.1.1"), 2*time.Second)
if ok {
	fmt.Println("192.168.1.1 is at", n.MAC)
}
```

`Resolve` sends one empty UDP datagram to the address's discard port (9), which nothing has to answer. The system resolves the address to send it, and `Resolve` returns the entry once it is usable. `ok` is false if it did not resolve in time: no one on the link has the address, or the address is not on a network this machine is on (the system resolves the router for those). A link-local IPv6 address needs its zone (`fe80::1%eth0`).

## Pinning (Linux, root)

```go
mac, _ := net.ParseMAC("52:54:00:00:00:21")
err := neigh.PinAsRoot(ifc.Index, netip.MustParseAddr("192.0.2.21"), mac) // permanent: nothing on the link changes it
err = neigh.UnpinAsRoot(ifc.Index, netip.MustParseAddr("192.0.2.21"))      // syscall.ENOENT if there is none
```

## Announcing and probing (Linux, root)

```go
vip := netip.MustParseAddr("192.0.2.10")

// Before taking an address: does anyone on the link have it? IPv4 probes come
// from 0.0.0.0 (RFC 5227); IPv6 solicitations from src, this machine's
// address on the interface.
who, taken, err := neigh.ProbeAsRoot(ifc.Index, ifc.HardwareAddr, src6, vip, time.Second)
if taken {
	return fmt.Errorf("%s is in use by %v", vip, who)
}

// Many at once, IPv4 and IPv6 together; the map holds those answered for.
answered, err := neigh.ProbeAllAsRoot(ifc.Index, ifc.HardwareAddr, src6, vips, time.Second)

// After taking it: tell the link (gratuitous ARP request and reply; for IPv6
// an unsolicited, overriding Neighbor Advertisement to all nodes). Repeat a
// few times, a second or so apart: switches and hosts miss single packets.
err = neigh.AnnounceAsRoot(ifc.Index, ifc.HardwareAddr, vip)
```

The probes ask again a third of the way through the wait, because one lost question or answer must not make an address look free. They return early once every address has been answered for. IPv4 and IPv6 are asked at the same time, so addresses that go unanswered in one family do not use up the other's wait. Answers from the interface's own hardware address are ignored. An IPv6 answer that gives no hardware address counts as answered, with a `nil` address.

## Tests

`go test ./...` runs as any user on every system. On Linux the root tests use a veth pair whose far end sits in a second network namespace, standing in for another machine on the link. Run them as `unshare -r -n go test ./...` as any user, or with `sudo go test ./...`; this machine's network is not touched.
