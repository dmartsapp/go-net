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

n, ok, err := neigh.Lookup(netip.MustParseAddr("192.168.1.1"))                     // on any interface
n, ok, err = neigh.Lookup(netip.MustParseAddr("192.168.1.1"), neigh.On("eth0"))    // on eth0 only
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

## Pinning, announcing and probing (Linux, root)

The address is all these need. The interface is the one that has the address, or else the one the system sends to it through (found by connecting a UDP socket, which sends nothing); its MAC and, for IPv6 probes, one of its IPv6 addresses (a global one, else its link-local one) are used. Options override what is worked out:

| Option | Overrides |
| --- | --- |
| `neigh.On("eth0")` | the interface. A link-local address's zone (`fe80::1%eth0`) says it too |
| `neigh.MAC(mac)` | the hardware address announced, or probed from |
| `neigh.Source(addr)` | where IPv6 probes come from (IPv4 probes come from 0.0.0.0, RFC 5227) |

```go
mac, _ := net.ParseMAC("52:54:00:00:00:21")
err := neigh.PinAsRoot(netip.MustParseAddr("192.168.1.21"), mac) // permanent: nothing on the link changes it
err = neigh.UnpinAsRoot(netip.MustParseAddr("192.168.1.21"))      // syscall.ENOENT if there is none

vip := netip.MustParseAddr("192.0.2.10")

// Before taking an address: does anyone on the link have it?
who, taken, err := neigh.ProbeAsRoot(vip, time.Second)
if taken {
	return fmt.Errorf("%s is in use by %v", vip, who)
}

// Many at once, IPv4 and IPv6 and different interfaces together; the map
// holds those answered for.
answered, err := neigh.ProbeAllAsRoot(vips, time.Second)

// After taking it: tell the link (gratuitous ARP request and reply; for IPv6
// an unsolicited, overriding Neighbor Advertisement to all nodes). Repeat a
// few times, a second or so apart: switches and hosts miss single packets.
err = neigh.AnnounceAsRoot(vip)                      // sent where vip is, as that interface's MAC
err = neigh.AnnounceAsRoot(vip, neigh.On("eth0"))    // a VIP held on a dummy, announced on eth0
```

When no interface can be worked out (an address only loopback leads to, say), the error asks for `neigh.On`.

The probes ask again a third of the way through the wait, because one lost question or answer must not make an address look free. They return early once every address has been answered for. Each family on each interface is asked at the same time, so addresses that go unanswered in one do not use up the others' wait. Answers from the probing hardware address are ignored. An IPv6 answer that gives no hardware address counts as answered, with a `nil` address.

## Tests

`go test ./...` runs as any user on every system. On Linux the root tests use a veth pair whose far end sits in a second network namespace, standing in for another machine on the link. Run them as `unshare -r -n go test ./...` as any user, or with `sudo go test ./...`; this machine's network is not touched.
