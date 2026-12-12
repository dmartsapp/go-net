# netlink

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/netlink.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/netlink)

A small, dependency-free netlink client for Linux: requests and answers, attributes, generic netlink families, and many requests pipelined on one socket. It is the plumbing under go-net's [addr](../addr), [iface](../iface), [route](../route), [neigh](../neigh) and [ipvs](../ipvs) modules. Use it directly for what they do not cover, such as nftables. Part of [go-net](https://github.com/dmartsapp/go-net). The standard library is its only dependency.

```bash
go get github.com/dmartsapp/go-net/netlink@latest
```

## Privileges

netlink itself needs nothing. Each request needs what the kernel asks of it: a dump (`RTM_GETLINK`, `RTM_GETADDR`, ...) works as any user, while a change (`RTM_NEWADDR`, IPVS, nftables) needs root (CAP_NET_ADMIN). go-net's other modules mark the functions that make such changes with an `AsRoot` suffix. This module only carries the requests, so its functions have no suffix.

On other systems every function that talks to the kernel returns an error that wraps `errors.ErrUnsupported`. The attribute helpers work everywhere.

## Requests

```go
import (
	"syscall"

	"github.com/dmartsapp/go-net/netlink"
)

// Every interface: a dump, answered with one message per interface.
msgs, err := netlink.Execute(netlink.Route, netlink.Request{
	Type:  syscall.RTM_GETLINK,
	Flags: netlink.FlagDump,
	Body:  make([]byte, syscall.SizeofIfInfomsg),
})
for _, m := range msgs {
	for _, a := range netlink.ParseAttrs(m.Data[syscall.SizeofIfInfomsg:]) {
		if a.Type == syscall.IFLA_IFNAME {
			fmt.Println(netlink.String(a.Data))
		}
	}
}
```

- **`Execute(protocol, Request)`** opens a socket, sends one request, collects the answer until the kernel says it is done, and closes the socket. `Request.Flags` takes `FlagDump` for a dump and `FlagAck` to have a change confirmed. The kernel's errors come back as `syscall.Errno`, so `errors.Is(err, syscall.EEXIST)` works. Use the protocol constants `Route`, `Netfilter` and `Generic`.
- **Always set `FlagAck` on a change.** The kernel says nothing when a change works unless asked to, so without it `Execute` waits `ReceiveTimeout` and fails with `EAGAIN` although the change was made. `Pipeline` and `Genl.Do` add it themselves.
- **`Dial(protocol)`** keeps a socket for many requests. `Conn.Execute` works as above.
- **`Conn.Pipeline(reqs, window)`** sends many requests without waiting for each answer. A window of them goes out, then their answers are read, and so on. It returns one error per request, `nil` for those that worked. This is how [addr](../addr)'s `PutAllAsRoot` renews thousands of address leases every few seconds on one socket.
- **`ReceiveTimeout`** (5 s) bounds every read, so a kernel that never answers cannot hang the caller.

## Attributes

| Function | Does |
|---|---|
| `AppendAttr(b, type, data)` | appends one attribute: length, type, value, padded to 4 bytes |
| `AppendNested(b, type, attrs)` | appends attributes nested in one, with the `Nested` flag set |
| `ParseAttrs(b)` | reads attributes; stops at a truncated one rather than reading past the end |
| `CString(s)`, `String(b)` | a NUL-terminated string value, and back |
| `U16(v)`, `U32(v)` | numbers in the machine's byte order, as most attributes hold them |
| `Uint16(b)`, `Uint32(b)`, `Uint64(b)` | and back; 0 for a value too short |
| `Native` | the machine's byte order, for the fixed headers before the attributes |

## Generic netlink

```go
g, err := netlink.GenlFamily("IPVS", 1) // the family's ID, looked up by name
if err != nil {
	return err // ENOENT: the family's module is not loaded
}
answers, err := g.Do(cmd, true /* dump */, attrs) // each answer's attributes
```

## Tests

`go test ./...` runs everywhere: the attribute tests and a fuzzer run on every system, and the kernel tests run on Linux as any user.
