# addr

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/addr.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/addr)

Lists the IP addresses of this machine's interfaces, on every system, as any user. On Linux it also adds and removes them, including **leased addresses**. The kernel removes a leased address by itself once its lifetime passes unless it is put again first. A program can hold an address for as long as it is alive, and no longer, even if it is killed. It is what [theLB](https://github.com/dmartsapp/thelb) holds its VIPs with. Part of [go-net](https://github.com/dmartsapp/go-net); depends on go-net's [netlink](../netlink).

```bash
go get github.com/dmartsapp/go-net/addr@latest
```

## Privileges

Functions that end in **`AsRoot`** need root (CAP_NET_ADMIN), and they are the only ones that do. On systems other than Linux they return an error that wraps `errors.ErrUnsupported`.

| Function | Needs | Linux | macOS, BSDs, Windows |
|---|---|---|---|
| `List` | any user | ✓ (with label, flags, protocol, lifetime) | ✓ (addresses and their networks) |
| `AddAsRoot` | root | ✓ | unsupported |
| `PutAsRoot` | root | ✓ | unsupported |
| `PutAllAsRoot` | root | ✓ | unsupported |
| `DeleteAsRoot` | root | ✓ | unsupported |

## Listing

```go
import "github.com/dmartsapp/go-net/addr"

list, err := addr.List()
for _, a := range list {
	fmt.Println(a.Index, a.Prefix, a.Label, a.Lifetime) // Lifetime 0: kept forever
}
```

`Addr` holds the interface's `Index`, the `Prefix` (address and network length), and on Linux the IPv4 `Label` (`eth0:vip`), the `Flags` (`IFA_F_*`), the `Proto` that says who added it (`HasProto`: the kernel reports one, Linux 6.1 and later), and the valid `Lifetime` left.

## Adding and removing

```go
ifc, _ := net.InterfaceByName("eth0")

err := addr.AddAsRoot(ifc.Index, netip.MustParsePrefix("192.0.2.10/32"), addr.Options{
	Label: "eth0:vip", // IPv4 only; must start with the interface's name
	Proto: 116,        // a number of your own, to find your addresses later
})
// syscall.EEXIST if it is there already

err = addr.AddAsRoot(ifc.Index, netip.MustParsePrefix("2001:db8::10/128"), addr.Options{Flags: addr.NoDAD})
// NoDAD: usable at once, without duplicate address detection

err = addr.DeleteAsRoot(ifc.Index, netip.MustParsePrefix("192.0.2.10/32"))
// syscall.EADDRNOTAVAIL if it is not there
```

## Leases

```go
vip := netip.MustParsePrefix("192.0.2.10/32")
for {
	// Gone 10 s after the last renewal, if this program dies.
	if err := addr.PutAsRoot(ifc.Index, vip, addr.Options{}, 10*time.Second); err != nil {
		return err
	}
	time.Sleep(3 * time.Second)
}
```

`PutAsRoot` adds the address, or replaces the one there, with a lifetime of whole seconds, one or more. Renew well within the lifetime: a third of it is a good interval. IPv4 addresses have had lifetimes since Linux 3.9.

`PutAllAsRoot` renews many leases at once on one netlink socket. It pipelines the requests, so thousands of addresses cost one socket, not thousands:

```go
leases := []addr.Lease{
	{Index: ifc.Index, Prefix: netip.MustParsePrefix("192.0.2.10/32")},
	{Index: ifc.Index, Prefix: netip.MustParsePrefix("192.0.2.11/32")},
}
failed, err := addr.PutAllAsRoot(leases, 10*time.Second)
for a, e := range failed {
	log.Printf("%s: %v", a, e) // the addresses that were not put, and why
}
// err: something that stopped it altogether
```

## Tests

`go test ./...` runs as any user. The tests that change addresses run in a network namespace of their own, so this machine's network is not touched: `unshare -r -n go test ./...` as any user, or `sudo go test ./...`.
