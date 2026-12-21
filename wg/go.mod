module github.com/dmartsapp/go-net/wg

go 1.27.5

require (
	github.com/dmartsapp/go-net/addr v0.3.3
	github.com/dmartsapp/go-net/iface v0.3.2
	github.com/dmartsapp/go-net/internal/pki v0.1.0
	github.com/dmartsapp/go-net/netlink v0.3.3
	github.com/dmartsapp/go-net/route v0.3.0
)

require (
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// In this repository the module is built against the modules beside it; a
// program that requires wg gets them from the proxy, at these versions or
// newer.
replace (
	github.com/dmartsapp/go-net/addr => ../addr
	github.com/dmartsapp/go-net/iface => ../iface
	github.com/dmartsapp/go-net/internal/pki => ../internal/pki
	github.com/dmartsapp/go-net/netlink => ../netlink
	github.com/dmartsapp/go-net/route => ../route
)
