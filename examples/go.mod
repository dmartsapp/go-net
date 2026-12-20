module github.com/dmartsapp/go-net/examples

go 1.27.5

require (
	github.com/dmartsapp/go-net/addr v0.3.1
	github.com/dmartsapp/go-net/ca v0.0.0
	github.com/dmartsapp/go-net/dns v0.0.0
	github.com/dmartsapp/go-net/iface v0.3.2
	github.com/dmartsapp/go-net/ipvs v0.0.0-00010101000000-000000000000
	github.com/dmartsapp/go-net/multipath v0.0.0
	github.com/dmartsapp/go-net/neigh v0.0.0-00010101000000-000000000000
	github.com/dmartsapp/go-net/netlink v0.3.0
	github.com/dmartsapp/go-net/ping v0.0.0
	github.com/dmartsapp/go-net/raft v0.0.0
	github.com/dmartsapp/go-net/route v0.3.0
	github.com/dmartsapp/go-net/telnet v0.0.0
	github.com/dmartsapp/go-net/udp v0.0.0-00010101000000-000000000000
	github.com/dmartsapp/go-net/web v0.0.0-00010101000000-000000000000
	github.com/dmartsapp/go-net/wg v0.0.0
	golang.org/x/net v0.65.0
)

require (
	github.com/dmartsapp/go-net/internal/pki v0.1.0 // indirect
	github.com/fatih/color v1.19.0 // indirect
	github.com/hashicorp/go-hclog v1.6.3 // indirect
	github.com/hashicorp/go-immutable-radix v1.3.1 // indirect
	github.com/hashicorp/go-metrics v0.7.0 // indirect
	github.com/hashicorp/go-msgpack/v2 v2.1.5 // indirect
	github.com/hashicorp/golang-lru v1.0.2 // indirect
	github.com/hashicorp/raft v1.8.0 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	go.etcd.io/bbolt v1.5.1 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// The examples always build against the modules beside them in this
// repository, so they can be run from a checkout: go run ./ping example.com
replace (
	github.com/dmartsapp/go-net/addr => ../addr
	github.com/dmartsapp/go-net/ca => ../ca
	github.com/dmartsapp/go-net/dns => ../dns
	github.com/dmartsapp/go-net/iface => ../iface
	github.com/dmartsapp/go-net/internal/pki => ../internal/pki
	github.com/dmartsapp/go-net/ipvs => ../ipvs
	github.com/dmartsapp/go-net/multipath => ../multipath
	github.com/dmartsapp/go-net/neigh => ../neigh
	github.com/dmartsapp/go-net/netlink => ../netlink
	github.com/dmartsapp/go-net/ping => ../ping
	github.com/dmartsapp/go-net/raft => ../raft
	github.com/dmartsapp/go-net/route => ../route
	github.com/dmartsapp/go-net/telnet => ../telnet
	github.com/dmartsapp/go-net/udp => ../udp
	github.com/dmartsapp/go-net/web => ../web
	github.com/dmartsapp/go-net/wg => ../wg
)
