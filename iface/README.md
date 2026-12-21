# iface

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/iface.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/iface)

Network interfaces: finding one and picking the address to send from, and listing them all with their kind and addresses, on every system, as any user. On Linux it also creates and changes them: dummy interfaces, veth pairs, IP-in-IP tunnels, MTU, hardware address, up and down, and removal. Part of [go-net](https://github.com/dmartsapp/go-net); how [shint](https://github.com/dmartsapp/shint)'s `--interface` works, and what [theLB](https://github.com/dmartsapp/thelb) builds its interfaces with. Depends on go-net's [netlink](../netlink) and [addr](../addr), and on `golang.org/x/net` and `x/sys` (the BSDs, Windows).

```bash
go get github.com/dmartsapp/go-net/iface@latest
```

## Privileges

Functions that end in **`AsRoot`** need root (CAP_NET_ADMIN), and they are the only ones that do. On systems other than Linux they return an error that wraps `errors.ErrUnsupported`.

| Function | Needs | Linux | macOS, BSDs, Windows |
|---|---|---|---|
| `Find`, `Interface.SourceFor` | any user | ✓ | ✓ |
| `List`, `ByName` | any user | ✓ (with kind and addresses) | ✓ (with kind where the system says it, and addresses) |
| `AddDummyAsRoot` | root | ✓ | unsupported |
| `AddVethAsRoot` | root | ✓ | unsupported |
| `AddIPIPAsRoot`, `AddIPIPExternalAsRoot` | root | ✓ | unsupported |
| `AddWireGuardAsRoot` (keys and peers: the `wg` package) | root | ✓ | unsupported |
| `SetUpAsRoot`, `SetMTUAsRoot`, `SetHardwareAddrAsRoot` | root | ✓ | unsupported |
| `DeleteAsRoot` | root | ✓ | unsupported |

## Sending from an interface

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

`SourceFor` picks one of the interface's addresses for each destination: one of the same family, and a link-local IPv6 address for a link-local destination. Binding the source address is the portable way to send from an interface, and it needs no privileges. Binding a device by name does need them on some systems. On Solaris and illumos an interface includes its logical interfaces (`net0:1`, ...).

## Listing

```go
links, err := iface.List()
for _, l := range links {
	fmt.Println(l.Index, l.Name, l.Kind, l.Flags, l.MTU, l.HardwareAddr)
	// Kind: "ethernet", "wifi", "loopback", "bridge", "veth", ... (see below)
	for _, a := range l.Addrs {
		fmt.Println("  ", a.Prefix) // 192.168.1.5/24, fe80::1c2a:5bff:fe3e:9d01/64
	}
}
l, err := iface.ByName("eth0") // syscall.ENODEV on Linux if there is none
```

`Kind` is what the system says the interface is, in the same words everywhere. iface never guesses: where a system doesn't say, or says something not yet seen on a real machine of that system, `Kind` is `""`.

| System | Kinds | From | `""` for |
|---|---|---|---|
| Linux | a virtual interface's driver (`veth`, `bridge`, `tun`, `ipip`, `dummy`, `wireguard`, `vlan`, ...), `loopback`, `ethernet` | the kernel (netlink) | an Ethernet-type interface on a machine with a Wi-Fi radio: Wi-Fi and wired are not told apart yet |
| macOS | `loopback`, `ethernet` (built in, USB adapters, virtual machines'), `wifi`, `thunderbolt`, `bridge`, `gif`, `stf`, `utun` | the kernel, as `ifconfig -v` prints `type:` | anything else |
| FreeBSD, NetBSD | `loopback`, `ethernet` | the interface type, and the media to tell wired from Wi-Fi | anything else (bridges, VLANs, tunnels: not yet seen) |
| OpenBSD | `loopback`, `ethernet`, `enc`, `pflog` | the same | anything else |
| Windows | `loopback`, `ethernet` | the adapter type | anything else |
| Solaris, illumos | `loopback` | the interface's flags | everything else: Solaris tells an interface's media only to programs with `net_rawaccess` |

Every interface is listed, including those that are down or have no address (their `Addrs` is empty). Each address is an [`addr.Addr`](../addr): the address with its network's length and, on Linux, its label, flags and the lifetime left. On Linux, `List` asks the kernel the same few questions however many interfaces there are; on a 10-interface Linux machine it takes about 0.2 ms, and on a Mac with 32 interfaces about 0.7 ms. On Solaris and illumos a logical interface (`net0:1`) is listed on its own, with its own addresses; `Find` folds them into the physical one.

## Creating and changing (Linux, root)

Creating takes a name, and returns the interface as the kernel made it. Everything else is optional:

| Option | Default | Applies to |
| --- | --- | --- |
| `iface.Index(n)` | the next free index (the returned `Link` says which) | every kind |
| `iface.NoARP` | answers ARP and neighbour discovery | every kind |
| `iface.Down` | brought up | every kind |
| `iface.Peer("veth1")` | the name with `p` added (`veth0p`) | veth |
| `iface.PeerIndex(n)` | the next free index | veth |
| `iface.LocalEnd(addr)` | left to the kernel: the address of the way to the far end | point-to-point IP-in-IP |
| `iface.TTL(n)` | the inner packet's | point-to-point IP-in-IP |

```go
// A dummy: takes addresses, drops what is sent through it. NoARP: its
// addresses are accepted, never announced - where a load balancer's backends
// hold the VIP.
vip0, err := iface.AddDummyAsRoot("vip0", iface.NoARP)
fmt.Println(vip0.Index) // the next free one

// Or at the index you choose; syscall.EEXIST if it is taken.
_, err = iface.AddDummyAsRoot("vip1", iface.Index(4242))

// A veth pair: what one end sends, the other receives. veth0 and veth0p.
_, err = iface.AddVethAsRoot("veth0")
_, err = iface.AddVethAsRoot("veth2", iface.Peer("veth3"), iface.Index(500), iface.PeerIndex(501))

// IP-in-IP, point to point: the far end is all it needs.
_, err = iface.AddIPIPAsRoot("tun0", netip.MustParseAddr("198.51.100.2"))
_, err = iface.AddIPIPAsRoot("tun1", netip.MustParseAddr("198.51.100.3"), iface.LocalEnd(netip.MustParseAddr("198.51.100.1")), iface.TTL(64))
// Or one that takes tunnelled packets from any sender and unwraps them (one
// per network namespace): IPVS's tunnel forwarding sends to such an interface
// on the backends.
_, err = iface.AddIPIPExternalAsRoot("tunl1")

err = iface.SetMTUAsRoot("veth0", 1400)         // syscall.EINVAL if out of range
err = iface.SetHardwareAddrAsRoot("veth0", mac) // a net.HardwareAddr
err = iface.SetUpAsRoot("veth0", false)         // down; true brings it up
err = iface.DeleteAsRoot("veth0")               // a veth pair goes together
```

To put an address on an interface, with or without a timeout, use go-net's [addr](../addr). `addr.PutAsRoot` holds an address as a lease the kernel ends by itself unless it is renewed, so the address goes with the program even if the program is killed. The iface example shows it end to end:

```bash
sudo go run ./iface add-dummy vip0 noarp
sudo go run ./iface plumb 192.0.2.10/32 3s 4s on=vip0   # renewed for 4 s, then it lapses
```
```
12:34:00  192.0.2.10/32 held: it lapses 3s from now unless renewed
12:34:01  192.0.2.10/32 held: it lapses 3s from now unless renewed
...
12:34:04  stopped renewing; the kernel removes 192.0.2.10/32 by itself
12:34:07  192.0.2.10/32 lapsed, 2.2s after the last renewal stopped
```

Every `Add...AsRoot` fails with `syscall.EEXIST` if the name (or the index asked for) is taken. The options apply to both ends of a veth pair, but `Index` to the named end only and `PeerIndex` to the peer only. Tunnel ends are IPv4 addresses.

## Tests

`go test ./...` runs as any user. The tests that create interfaces run in a network namespace of their own, so this machine's network is not touched: `unshare -r -n go test ./...` as any user, or `sudo go test ./...`.
