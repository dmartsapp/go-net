module github.com/dmartsapp/go-net/examples

go 1.27.5

require (
	github.com/dmartsapp/go-net/dns v0.0.0
	github.com/dmartsapp/go-net/iface v0.0.0
	github.com/dmartsapp/go-net/ping v0.0.0
	github.com/dmartsapp/go-net/telnet v0.0.0
	github.com/dmartsapp/go-net/udp v0.0.0-00010101000000-000000000000
	github.com/dmartsapp/go-net/web v0.0.0-00010101000000-000000000000
	golang.org/x/net v0.64.0
)

require golang.org/x/sys v0.50.0 // indirect

// The examples always build against the modules beside them in this
// repository, so they can be run from a checkout: go run ./ping example.com
replace (
	github.com/dmartsapp/go-net/dns => ../dns
	github.com/dmartsapp/go-net/iface => ../iface
	github.com/dmartsapp/go-net/ping => ../ping
	github.com/dmartsapp/go-net/telnet => ../telnet
	github.com/dmartsapp/go-net/udp => ../udp
	github.com/dmartsapp/go-net/web => ../web
)
