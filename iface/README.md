# iface

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/iface.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/iface)

Network interfaces: finding one and picking the address to send from, and listing them all with their kind, on every system, as any user. On Linux it also creates and changes them: dummy interfaces, veth pairs, IP-in-IP tunnels, MTU, hardware address, up and down, and removal. Part of [go-net](https://github.com/dmartsapp/go-net); how [shint](https://github.com/dmartsapp/shint)'s `--interface` works, and what [theLB](https://github.com/dmartsapp/thelb) builds its interfaces with. Depends on go-net's [netlink](../netlink).

```bash
go get github.com/dmartsapp/go-net/iface@latest
```

## Privileges

Functions that end in **`AsRoot`** need root (CAP_NET_ADMIN), and they are the only ones that do. On systems other than Linux they return an error that wraps `errors.ErrUnsupported`.

| Function | Needs | Linux | macOS, BSDs, Windows |
|---|---|---|---|
| `Find`, `Interface.SourceFor` | any user | ✓ | ✓ |
| `List`, `ByName` | any user | ✓ (with kind) | ✓ (without kind) |
| `AddDummyAsRoot` | root | ✓ | unsupported |
| `AddVethAsRoot` | root | ✓ | unsupported |
| `AddIPIPAsRoot`, `AddIPIPExternalAsRoot` | root | ✓ | unsupported |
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
	// Kind, on Linux: "dummy", "veth", "ipip", "bridge", ...; "" for a physical one
}
l, err := iface.ByName("eth0") // syscall.ENODEV on Linux if there is none
```

## Creating and changing (Linux, root)

```go
// A dummy: takes addresses, drops what is sent through it. NoARP: its
// addresses are accepted, never announced - where a load balancer's backends
// hold the VIP.
err := iface.AddDummyAsRoot("vip0", iface.NoARP)

// A veth pair: what one end sends, the other receives.
err = iface.AddVethAsRoot("veth0", "veth1")

// IP-in-IP. Point to point:
err = iface.AddIPIPAsRoot("tun0", iface.IPIP{
	Local:  netip.MustParseAddr("198.51.100.1"), // may be left unset
	Remote: netip.MustParseAddr("198.51.100.2"),
	TTL:    64, // 0: the inner packet's
})
// Or one that takes tunnelled packets from any sender and unwraps them (one
// per network namespace): IPVS's tunnel forwarding sends to such an interface
// on the backends.
err = iface.AddIPIPExternalAsRoot("tunl1")

l, _ := iface.ByName("veth0")
err = iface.SetMTUAsRoot(l.Index, 1400)            // syscall.EINVAL if out of range
err = iface.SetHardwareAddrAsRoot(l.Index, mac)    // a net.HardwareAddr
err = iface.SetUpAsRoot(l.Index, false)            // down; true brings it up
err = iface.DeleteAsRoot(l.Index)                  // a veth pair goes together
```

To put an address on an interface, with or without a timeout, use go-net's [addr](../addr). `addr.PutAsRoot` holds an address as a lease the kernel ends by itself unless it is renewed, so the address goes with the program even if the program is killed. The iface example shows it end to end:

```bash
sudo go run ./iface add-dummy vip0 noarp
sudo go run ./iface plumb vip0 192.0.2.10/32 3s 4s   # renewed for 4 s, then it lapses
```
```
12:34:00  192.0.2.10/32 held: it lapses 3s from now unless renewed
12:34:01  192.0.2.10/32 held: it lapses 3s from now unless renewed
...
12:34:04  stopped renewing; the kernel removes 192.0.2.10/32 by itself
12:34:07  192.0.2.10/32 lapsed, 2.2s after the last renewal stopped
```

Every `Add...AsRoot` brings the interface up unless given `iface.Down`, and fails with `syscall.EEXIST` if the name is taken. The options apply to both ends of a veth pair. Tunnel ends are IPv4 addresses.

## Tests

`go test ./...` runs as any user. The tests that create interfaces run in a network namespace of their own, so this machine's network is not touched: `unshare -r -n go test ./...` as any user, or `sudo go test ./...`.
