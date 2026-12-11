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

`Addr` holds the interface's `Index` and name (`Interface`), the `Prefix` (address and network length), and on Linux the IPv4 `Label` (`eth0:vip`), the `Flags` (`IFA_F_*`; `FlagNoDAD`), the `Proto` that says who added it (`HasProto`: the kernel reports one, Linux 6.1 and later), and the valid `Lifetime` left.

## Adding and removing

The address is all that is needed. It goes on the interface that already has it, or else on the one with an address on its network (the longest such network). Options are for what cannot be worked out:

| Option | What it does |
| --- | --- |
| `addr.On("vip0")` | the interface, when neither of those says - a `/32` VIP on a dummy, say. A link-local address's zone (`fe80::10%eth0`) says it too |
| `addr.Label("vip")` | an IPv4 label; `vip` on `eth0` becomes `eth0:vip` |
| `addr.Proto(116)` | a number of your own (`IFA_PROTO`), to find your addresses in `List` later |
| `addr.NoDAD` | IPv6: usable at once, without duplicate address detection |

```go
err := addr.AddAsRoot(netip.MustParsePrefix("10.0.0.50/24")) // on the interface on 10.0.0.0/24
// syscall.EEXIST if it is there already

err = addr.AddAsRoot(netip.MustParsePrefix("192.0.2.10/32"), addr.On("vip0"), addr.Label("vip"), addr.Proto(116))
err = addr.AddAsRoot(netip.MustParsePrefix("2001:db8::10/128"), addr.On("vip0"), addr.NoDAD)

err = addr.DeleteAsRoot(netip.MustParseAddr("192.0.2.10")) // its interface and length are found
// an error wrapping syscall.EADDRNOTAVAIL if no interface has it
```

When no interface can be worked out, or more than one could be, the error says so and asks for `addr.On`.

## Leases

```go
vip := netip.MustParsePrefix("192.0.2.10/32")
for {
	// Gone 10 s after the last renewal, if this program dies. After the first
	// put, the address is on vip0, so renewals find it without On.
	if err := addr.PutAsRoot(vip, 10*time.Second, addr.On("vip0")); err != nil {
		return err
	}
	time.Sleep(3 * time.Second)
}
```

`PutAsRoot` adds the address, or replaces the one there, with a lifetime of whole seconds, one or more. Renew well within the lifetime: a third of it is a good interval. IPv4 addresses have had lifetimes since Linux 3.9.

`PutAllAsRoot` puts many addresses at once, with the same options, on one netlink socket. It pipelines the requests, so thousands of addresses cost one socket, not thousands:

```go
vips := []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("192.0.2.11/32")}
failed, err := addr.PutAllAsRoot(vips, 10*time.Second, addr.On("vip0"))
for a, e := range failed {
	log.Printf("%s: %v", a, e) // the addresses that were not put, and why
}
// err: something that stopped it altogether
```

## Tests

`go test ./...` runs as any user. The tests that change addresses run in a network namespace of their own, so this machine's network is not touched: `unshare -r -n go test ./...` as any user, or `sudo go test ./...`.
