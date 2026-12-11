module github.com/dmartsapp/go-net/route

go 1.27.5

require (
	github.com/dmartsapp/go-net/netlink v0.3.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)

replace github.com/dmartsapp/go-net/netlink => ../netlink
