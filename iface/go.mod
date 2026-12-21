module github.com/dmartsapp/go-net/iface

go 1.27.5

require (
	github.com/dmartsapp/go-net/addr v0.3.3
	github.com/dmartsapp/go-net/netlink v0.3.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)

// In this repository the module is built against the modules beside it; a
// program that requires iface gets addr v0.3.3 and netlink v0.3.0 or newer
// from the proxy.
replace (
	github.com/dmartsapp/go-net/addr => ../addr
	github.com/dmartsapp/go-net/netlink => ../netlink
)
