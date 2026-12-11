module github.com/dmartsapp/go-net/addr

go 1.27.5

require github.com/dmartsapp/go-net/netlink v0.3.0

// In this repository the module is built against the netlink beside it; a
// program that requires addr gets netlink v0.3.0 or newer from the proxy.
replace github.com/dmartsapp/go-net/netlink => ../netlink
