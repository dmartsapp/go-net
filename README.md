# go-net

[![CI](https://github.com/dmartsapp/go-net/actions/workflows/ci.yaml/badge.svg)](https://github.com/dmartsapp/go-net/actions/workflows/ci.yaml)
[![Docs](https://img.shields.io/badge/docs-go--net.dmarts.app-blue)](https://go-net.dmarts.app/)

**Documentation: [go-net.dmarts.app](https://go-net.dmarts.app/)**: every module's API, with a working example for each function, type and method.

Networking for Go programs: checks that work without root wherever the system allows it, and, on Linux, the kernel plumbing a load balancer is built from (interfaces, tunnels, addresses with leases, routes, neighbours, IPVS); and what a cluster of services needs between its machines (Raft consensus, a certificate authority). They are what [shint](https://github.com/dmartsapp/shint)'s commands and [theLB](https://github.com/dmartsapp/thelb)'s data plane run underneath.

Each directory is a **Go module of its own**, so import only the one you need. Each is versioned on its own.

**Root is in the name.** A function that needs root or administrator rights ends in **`AsRoot`** (`iface.AddVethAsRoot`, `addr.PutAsRoot`, `ipvs.OpenAsRoot`, ...), and only those do. Everything else works as any user. Where a task can be done either way, there is a function for each: `neigh.Resolve` finds who has an address as any user, and `neigh.ProbeAsRoot` asks the link directly.

**Only what is needed.** A function asks for what it cannot work out and nothing more; the rest are options with defaults. An address finds its own interface (the one that has it, or the one on its network), a neighbour probe finds the interface, MAC and source from the route to the address, an interface gets the next free index, an IPVS destination takes the service's port. `addr.On("eth0")`, `iface.Index(4242)`, `neigh.MAC(mac)` and the like are there for when the default is not what you want.

### Checks (any user, every system)

| Module | Import path | What it does | Behind shint's | Depends on |
|---|---|---|---|---|
| [ping](ping) | `github.com/dmartsapp/go-net/ping` | ICMP echo: each request's reply, timeout or ICMP error (unreachable, out of hops, too big), statistics | `ping` | `golang.org/x/net`, `x/sys` |
| [telnet](telnet) | `github.com/dmartsapp/go-net/telnet` | TCP port checks: open, closed, filtered or unreachable, how long the connection took, runs of attempts, statistics | `telnet` | the standard library only |
| [udp](udp) | `github.com/dmartsapp/go-net/udp` | UDP probes: a reply (open), port unreachable (closed) or silence (open\|filtered), what came back, runs, statistics | `udp` | the standard library only |
| [web](web) | `github.com/dmartsapp/go-net/web` | HTTP and HTTPS checks: status, headers, body, bytes on the wire, where the time went per hop (DNS, connect, TLS, wait, download), redirects, runs, statistics | `web` | the standard library only |
| [dns](dns) | `github.com/dmartsapp/go-net/dns` | Lookups both ways through the system's resolver; questions to DNS servers directly, as `dig` asks; a name's zone and name servers | `dns`, `rdns`, the lookup before every check | `golang.org/x/net` |
| [speed](speed) | `github.com/dmartsapp/go-net/speed` | Throughput between two machines, as iperf3 measures it: TCP goodput per stream and in total, UDP loss, order and jitter, either direction or both; a server with limits that only ever sends to its own client | `speed`, `listen speed` | the standard library only |

### The machine's network (reading: any user, every system; changing: Linux, `AsRoot`)

| Module | Import path | Any user | Linux, root (`AsRoot`) | Depends on |
|---|---|---|---|---|
| [iface](iface) | `github.com/dmartsapp/go-net/iface` | find an interface and the address to send from; list interfaces with their kind and addresses | create dummy interfaces, veth pairs and IP-in-IP tunnels (point to point, or taking any sender's); set MTU, hardware address, up/down; remove | [netlink](netlink), [addr](addr), `golang.org/x/net`, `x/sys` |
| [addr](addr) | `github.com/dmartsapp/go-net/addr` | list addresses (label, flags, lifetime) | add and remove addresses; **leases**: addresses the kernel removes by itself unless renewed, thousands renewed on one socket | [netlink](netlink) |
| [route](route) | `github.com/dmartsapp/go-net/route` | the routing table; which route and gateway carry traffic; where the system sends from | add, replace and remove routes | [netlink](netlink), `golang.org/x/net`, `x/sys` |
| [neigh](neigh) | `github.com/dmartsapp/go-net/neigh` | the neighbour table (ARP, NDP); resolve an address | pin entries; announce an address (gratuitous ARP, unsolicited NA); probe the link for who has addresses (RFC 5227, NS) | [netlink](netlink), `golang.org/x/net`, `x/sys` |
| [ipvs](ipvs) | `github.com/dmartsapp/go-net/ipvs` | (IPVS answers root only) | virtual services, destinations by direct routing, tunnel or NAT, counters, persistence, connection sync daemons | [netlink](netlink) |
| [wg](wg) | `github.com/dmartsapp/go-net/wg` | WireGuard keys: make them, read them, the public key from the private; **a peer from its certificate**: checked against a root and the published CRLs, its key and addresses read from it | WireGuard tunnels: a device with its key, port and addresses; peers with an endpoint, allowed networks (routed through the device), keepalive, preshared key; each peer's last handshake and bytes | [netlink](netlink), [iface](iface), [addr](addr), [route](route) |
| [netlink](netlink) | `github.com/dmartsapp/go-net/netlink` | the netlink client under the modules above: requests, attributes, generic netlink, pipelining | (as each request needs) | the standard library only |

### Storage (any user, Linux)

| Module | Import path | What it does | Depends on |
|---|---|---|---|
| [multipath](multipath) | `github.com/dmartsapp/go-net/multipath` | the paths to SAN storage over iSCSI and NVMe over TCP: the ports on both ends (IQNs, NQNs), the devices each path reaches - disks, tape drives, changers - and which are the same device on several paths, paths down or in standby, devices with one path or one point of failure, error counters and which grew; read from sysfs, nothing sent. Fibre Channel, SAS and NVMe over FC or RDMA are named, not read, until there is hardware to test them on | the standard library only |

### Clusters (any user, every system)

| Module | Import path | What it does | Depends on |
|---|---|---|---|
| [raft](raft) | `github.com/dmartsapp/go-net/raft` | a state machine kept the same on several machines (Raft consensus): give it your state machine and a shared secret; members talk by mutual TLS made from the secret alone, join through any member, and pass changes to the leader; a member that restarts replaces itself; in memory, or on disk | HashiCorp's `raft`, `go-hclog`, `go.etcd.io/bbolt` |

### Security (any user, every system)

| Module | Import path | What it does | Depends on |
|---|---|---|---|
| [ca](ca) | `github.com/dmartsapp/go-net/ca` | a small certificate authority: root and intermediate CAs, keys and end certificates from a name alone, requests from elsewhere signed after checking them, WireGuard keys certified (`IssueFor`), name constraints, revocation and CRLs, revocation checked on the receiving side and in TLS, TLS configs; files under any names, so CAs and certificates kept by mkcert, openssl or cfssl load as they are; ECDSA P-256/P-384/P-521, Ed25519, post-quantum ML-DSA-65/87, RSA-4096 for legacy; plain PEM that openssl reads | the standard library only |

[wg](wg) - listed with the machine's network, as its tunnels need Linux and root - checks a WireGuard peer's certificate with `CheckCert`, by the same code as `ca`: the two share `internal/pki`, go-net's own base for keys and certificate checks, which programs cannot import. Both use Go's `crypto/x509` and `crypto/tls` for everything those already do - chains, names, uses, hosts - and add only what Go leaves out: a CA that issues and revokes, CRLs checked on the receiving side, and certificates for WireGuard (X25519) keys. How to report a vulnerability, and how go-net is watched: [SECURITY.md](SECURITY.md).

More modules come as shint's other commands move here: Wake-on-LAN, NTP, TLS certificate checks, sockets.

```bash
go get github.com/dmartsapp/go-net/ping@latest
```

Requires Go 1.27.5 or newer. The modules are at **v0.3.x** (see [Versions](#versions)): ready to use, with an API that may still change until v1.0.0, which comes once shint and theLB have shipped on them.

## How every module works

- **Typed results, no printing.** Every request or attempt ends as a value: what came back, how long it took, and, when it failed, an error you can tell apart with `errors.Is` and `errors.As`. The kernel's refusals come back as `syscall.Errno` (`errors.Is(err, syscall.EEXIST)`), and what a system cannot do wraps `errors.ErrUnsupported`.
- **A context ends anything.** Cancel it (Ctrl+C) or give it a deadline. A run then returns at once with what had finished, so a caller can still print statistics.
- **Addresses, not names.** Checks take `netip.Addr` and `netip.AddrPort`. Look a name up first (`dns.Lookup`, or any other way): the lookup gets its own time limit, the address family is chosen there, and every address of a name is checked on its own.
- **`Source` picks the address to send from**, per destination: a `func(dst netip.Addr) (netip.Addr, error)`, which `iface.Interface.SourceFor` provides.
- **The zero value is ready to use**, and a settings struct can be shared by goroutines.
- **Times come from the system's finest clock** (the performance counter on Windows, where Go's own clock is too coarse for a round trip on the same network).
- **Network namespaces are respected.** The Linux modules use the calling thread's namespace, so a goroutine that has entered another one (locked to its thread) reads and changes that one.

Checks together:

```go
addrs, err := dns.Lookup(ctx, "example.com", "ip") // go-net/dns
if err != nil {
	return err
}
ifc, err := iface.Find("en0") // go-net/iface
if err != nil {
	return err
}

p := &ping.Pinger{Count: 4, Source: ifc.SourceFor} // go-net/ping
replies, err := p.Run(ctx, addrs...)
fmt.Println(ping.Summarize(replies))

c := &telnet.Checker{Count: 4, Source: ifc.SourceFor} // go-net/telnet
results, err := c.Run(ctx, netip.AddrPortFrom(addrs[0], 443))
fmt.Println(telnet.Summarize(results))
```

A load balancer's director, as root on Linux. Each call takes only what it must; the interface, MAC, source address, protocol, port and weight are worked out or defaulted:

```go
vip := netip.MustParseAddr("192.0.2.10")

// Is the VIP free? Ask the link, not the cache - on the interface that
// leads to it, from that interface's MAC.
if who, taken, _ := neigh.ProbeAsRoot(vip, time.Second); taken {
	return fmt.Errorf("%s is in use by %v", vip, who)
}
// Hold it as a lease: if this program dies, the VIP goes with it.
hold := func() error { return addr.PutAsRoot(netip.PrefixFrom(vip, 32), 10*time.Second, addr.On("eth0")) }
if err := hold(); err != nil {
	return err
}
go func() {
	for range time.Tick(3 * time.Second) {
		_ = hold()
	}
}()
_ = neigh.AnnounceAsRoot(vip) // tell the link, from eth0, where the VIP is

// Balance port 80 over two backends, by IP-in-IP.
c, err := ipvs.OpenAsRoot()
if err != nil {
	return err
}
web := ipvs.Service{Addr: vip, Port: 80} // TCP
_ = c.AddService(web)
_ = c.AddDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.21"), Weight: 1, Forward: ipvs.Tunnel}) // port 80
_ = c.AddDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.22"), Forward: ipvs.Tunnel})
// On each backend: iface.AddIPIPExternalAsRoot("tunl1"), and the VIP on a NOARP dummy.
```

## Examples

[examples](examples) is a module of small programs built on the others, one per module, with a subcommand for each of its functions. They show how each function is used and let you try them on a system. From a checkout:

```bash
cd examples
go run ./ping -c 4 example.com
go run ./telnet -c 3 example.com 443
go run ./udp -hex "00 00 01 00 00 01 00 00 00 00 00 00 00 00 01 00 01" 1.1.1.1 53
go run ./web -c 3 -timing https://example.com/
go run ./dig example.com MX @1.1.1.1
go run ./dig -x -c 3 1.1.1.1

go run ./iface list
go run ./addr list
go run ./route table
go run ./route match 1.1.1.1
go run ./neigh table
go run ./neigh resolve 192.168.1.1
go run ./multipath local                                  # the paths to SAN storage, and this machine's own devices
go run ./raft demo                                         # three members in one process, and a failover
go run ./ca demo                                           # a root, an intermediate, certificates, mutual TLS, a revocation
go run ./ca issue -ca pki/issuing -out pki/certs api.test 10.0.0.5

sudo go run ./iface add-dummy vip0 noarp                  # up, the next free index
sudo go run ./iface plumb 192.0.2.10/32 10s on=vip0       # an address with a timeout, renewed until Ctrl+C
sudo go run ./route add 10.99.0.0/16 via 192.0.2.254 dev eth0
sudo go run ./neigh probe 192.0.2.10 2001:db8::10
sudo go run ./ipvs add-service 192.0.2.10:80 sched=wrr
sudo go run ./wg up wg0 a.key listen=51820 address=10.9.0.1/24   # a WireGuard tunnel (go run ./wg key > a.key)
```

`bash examples/check-linux.sh` runs every command of the iface, addr, route, neigh, ipvs and netlink examples in a network namespace of its own, as root through sudo, and checks each result (112 checks). Run as any user with `NOSUDO=1 unshare -r -n bash examples/check-linux.sh`, it does everything but IPVS. `bash examples/check-wg.sh` runs a WireGuard tunnel between two sites, each a network namespace, joined by a routed "internet", and checks it (38 checks). `bash examples/check-raft.sh` runs the raft example as three member processes, as any user on any system (18 checks). `bash examples/check-ca.sh` runs the ca example through a CA's life and has openssl check every file it writes, for every key algorithm (53 checks with OpenSSL 3.5 or newer).

## Versions

Each module is tagged on its own, with its directory in front: `ping/v0.3.0`, `ipvs/v0.3.0`, and so on; `go get github.com/dmartsapp/go-net/ping@latest` picks the newest. The repository's plain tags (`v0.9.0` to `v2.0.1`) are go-ping's.

CI compares each module's exported API with its latest tag on every push (`make api-check`, with [apidiff](https://pkg.go.dev/golang.org/x/exp/cmd/apidiff), for Linux, macOS and Windows) and names the next version that fits: a patch when nothing exported changed, a minor version for additions, and for a change that breaks programs using it, a minor version while the module is at v0 - and never a patch, as the v0.3.1 tags of `iface`, `addr` and `neigh` were. Once a module is at v1, such a change fails CI: it needs a new major version, under a new module path.

- **web/v0.3.2**: `BytesSent` counts the whole request when the response comes back before net/http's write goroutine has counted it ([#17](https://github.com/dmartsapp/go-net/issues/17)). On a busy machine a request could read 0 bytes sent: the server had the request and answered, but the count was still a few instructions away. `Check` and `Run` now wait for the writes running on the request's connections before they count, for one second at most: a write still running then is one the server stopped reading, and the count is what reached it by then.
- **udp/v0.3.2**, **dns/v0.3.3**: a closed UDP port reads as closed on Windows too ([#15](https://github.com/dmartsapp/go-net/issues/15)). Go turns off Windows' "port unreachable" report on every UDP socket, so a closed port could only time out there: `udp` said open|filtered after the timeout, and `dns` waited the timeout for a server with nothing on its port. Both turn the report back on: `udp` says closed at once, and `dns` fails with `ECONNREFUSED`, as on other systems. Tested on Windows: a closed port is reported in 1-5 ms instead of after the 5-second timeout.
- **ping/v0.3.3**: when no address can be pinged at all - no ICMP socket, as for a normal user on the BSDs, Solaris and illumos, or a `Source` refused for every one - `Run` ends every request at once with its error, instead of waiting the interval between them: five requests a second apart took 4 seconds to fail, now a few milliseconds ([#14](https://github.com/dmartsapp/go-net/issues/14)). Tested on FreeBSD, NetBSD, OpenBSD, Solaris, illumos, Linux and macOS.
- **iface/v0.4.0**: every interface with its kind and addresses in one call. `Link` has `Addrs`, which `List` and `ByName` fill in on every system: each address with its network's length (`192.168.1.5/24`) as an `addr.Addr`, and on Linux its label, flags and lifetime. Interfaces that are down or have no address are listed with none. `Link.Kind` is now filled in on every system, from what the system says, never guessed: on Linux also `loopback` and `ethernet` (where it was `""`), on macOS `wifi`, `ethernet`, `thunderbolt`, `bridge`, `utun` and more, on the BSDs and Windows `loopback` and `ethernet`, on Solaris `loopback` (see [iface](iface#listing)). On Linux `List` asks the kernel the same few questions however many interfaces there are. iface now depends on [addr](addr), `golang.org/x/net` and `x/sys`.
- **netlink/v0.3.3**: a read from the kernel keeps only the bytes that came, from a shared 64 KiB buffer, instead of a new 64 KiB buffer for every read: `iface.List` on Linux allocates 179 KB instead of 680 KB.
- **ca/v0.7.0**: files under any names. `Load`, `LoadCert` and both `Save` methods take `FileOption`s: `Names(cert, key)` for the certificate and the key - relative to the directory, or absolute - and `CRLFile` for a CA's revocation list, so mkcert's `rootCA.pem` and `rootCA-key.pem`, openssl's demoCA, cfssl's `web.pem` and `web-key.pem`, or a certificate and its key in two trees load as they are. Without options a CA is `ca.crt`, `ca.key` and `crl.pem`, as before, and an end certificate `cert.crt` and `cert.key`. `Save` replaces only its own files: it refuses, before writing anything, to replace another certificate (a renewal for the same names is replaced), another key with no certificate beside it, or another CA's CRL. `Load` refuses an end certificate and another CA's CRL, and `LoadCert` a CA's certificate. **Breaking**: `LoadCert(dir, name)` and `Cert.Save(dir, name)` lose `name` - use `Names(name+".crt", name+".key")`, or the defaults; calls to `Load(dir)` and `Authority.Save(dir)` compile as they are. The README also shows bundling a certificate as `.p12` with go-pkcs12, and a Kubernetes user's request.
- **ca/v0.6.0**: `Authority.CheckCert` checks a whole `Cert`, through the chain it carries, against the CA's own revocations and the lists of the CAs under it (`CRL`) ([#10](https://github.com/dmartsapp/go-net/issues/10)). `ErrIncompleteChain` replaces Go's "certificate signed by unknown authority" when a chain stops short of the root - a certificate given without its intermediates - and names the certificate and the issuer that is missing; `Authority.Check` and `CheckCert` return it too. `Usage` and `Host` check what a certificate is for - its extended key usages along the chain, and the DNS names or IP addresses it is for - on both `CheckCert`s, with Go's TLS rules and Go's error types. New API, and a clearer error in place of Go's for a missing chain.
- **ca/v0.5.0**: the receiving side checks revocation ([#9](https://github.com/dmartsapp/go-net/issues/9)). `CheckCert` checks a certificate against the roots, the intermediates and the published CRLs, with no CA at hand; `ParseCRL` reads a CRL; `ErrStaleCRL` is a list past its next update. `Revocations` refuses revoked peers in TLS, for either side, through `tls.Config.VerifyConnection` - resumed sessions included - and `Set` swaps in newer lists while it runs. New API only.
- **ca/v0.4.1**: `Authority.Check` refuses a certificate under an intermediate the CA revoked; it checked only the certificates the CA signed directly ([#8](https://github.com/dmartsapp/go-net/issues/8)). The CRL always listed the intermediate, and `wg.CheckCert` with that CRL refused what is under it.
- **ca/v0.4.0**, **wg/v0.4.0**, with **internal/pki/v0.1.0** under both: `ca` and `wg` share one base for keys and certificate checks ([#5](https://github.com/dmartsapp/go-net/issues/5)), so a certificate is valid by one definition on both sides. `ca` certifies a WireGuard (X25519) key with `Authority.IssueFor`, and has `X25519` and `ErrExpired` ([#6](https://github.com/dmartsapp/go-net/issues/6)). `wg` checks a peer's certificate with `CheckCert` - against the roots, the intermediates and the published CRLs - and gives its key, name, addresses and end (`Certified`), with `ErrRevoked`, `ErrExpired`, `ErrStaleCRL` and `Key.ECDH` ([#7](https://github.com/dmartsapp/go-net/issues/7)). Nothing is removed or changed: new API only. `internal/pki` is go-net's own - programs cannot import it, and it promises nothing between versions - but it is tagged, as `ca` and `wg` require it.
- **multipath/v0.2.0**: reads only what it has been run on - iSCSI and NVMe over TCP (and NVMe's loopback). Fibre Channel, SAS, and NVMe over FC or RDMA are no longer read: a port or controller of theirs is named in a `NotRead` problem, and the devices behind it are left out. Gone with them: the `FC`, `SAS`, `NVMeFC` and `NVMeRDMA` transports, `Port`'s `Node`, `State`, `Speed`, `Fabric` and `Counters`, `LinkCounters`, `Remote`'s `Node` and `Roles`, and the `SharedFabric`, `PortDown` and `LinkErrors` problems. `Independent` counts cards only. A breaking change, so a minor version while the module is at v0.
- **multipath/v0.1.0**: new module, the paths to SAN storage on Linux, as any user (see [multipath](multipath)): Fibre Channel, iSCSI, SAS and NVMe over fabrics, read from sysfs. It lists the ports on both ends, the devices each path reaches (disks, tape drives, changers) and which paths reach the same device. It also reports paths down or in standby, and devices with one path or one point of failure. Disk details and FC link counters come with `Detailed()`. `Grown` compares two reads and names the error counters that grew; the totals alone are not problems, as the kernel's own probing counts in them.
- **speed v0.3.2**: a test that starts the moment the last one ended is no longer refused. The server let go of a test only after closing its sockets and after `OnTest` returned, so a client starting its next test at once was told another test was running. Now it lets go before `OnTest`, and a test that arrives while the running one is past its planned end waits for it, up to 2 seconds. A test that arrives while one is still measuring is refused at once, as before.
- **netlink v0.3.2, dns v0.3.2, addr v0.3.3, ipvs v0.3.4, iface v0.3.4, route v0.3.2, ping v0.3.2**: values that could wrap fail instead, found by gosec, which now runs in every lint. `netlink.AppendAttr` panics on more than 65531 bytes of data, whose 16-bit length would wrap and leave the rest read as attributes of their own; `dns` refuses a TCP query over 65535 bytes; `addr.PutAsRoot` and `PutAllAsRoot` refuse a lease over 4294967294 seconds; an `ipvs` `Persistence` below zero is off, and over 4294967295 seconds is that; `iface.SetMTUAsRoot` refuses an MTU outside 0 to 2147483647 with `syscall.EINVAL`, and `iface.Index` and `PeerIndex` over 2147483647 are refused as negative ones are; a `route` `Metric` outside 0 to 4294967295 fails before anything is sent; `ping`'s ICMP identifiers start from crypto/rand.
- **Documentation patches** (addr v0.3.2, ca, dns, netlink, ping, raft, route, telnet, udp, web and wg v0.3.1, iface and ipvs v0.3.3, neigh v0.3.2): every exported name documented, with an example; no change in behaviour.
- **wg/v0.3.0**: new module, WireGuard tunnels on Linux (see [wg](wg)): keys as wg(8) writes them; a device with its addresses, peers with the routes to what they allow. **iface v0.3.2** adds `AddWireGuardAsRoot`, which it builds on.
- **ca/v0.3.0**: new module, a small certificate authority (see [ca](ca)). It replaces dmartsapp's simplipki.
- **ipvs v0.3.2**: a destination's weight 0 is 0 again. v0.3.1 took `AddDest`'s weight 0 as 1, which gave a backend added at 0 - waiting for its checks, as theLB adds them - traffic at once. Give `Weight: 1` or more to send a destination traffic.
- **iface, addr, neigh, ipvs v0.3.1**: only what is needed. Parameters the module can work out became options with defaults: an interface gets the next free index unless `iface.Index` asks for one; an address finds its interface (`addr.On` to choose), and `addr.Label` takes the label alone; a neighbour probe, pin or announcement finds its interface, MAC and source from the route (`neigh.On`, `neigh.MAC`, `neigh.Source`); an IPVS destination takes the service's port, and a service TCP. Interfaces are named, never indexed, and the functions that create them return the new interface. These change the API of those four modules; `neigh.Lookup` too now takes the address first and finds the interface.
- **raft/v0.3.0**: new module, a state machine kept the same on several machines (see [raft](raft)).
- **v0.3.0** (all modules): the kernel's side, from theLB and shint. New modules: `netlink` (the client under the rest: attributes, generic netlink, pipelined requests), `addr` (addresses, with leases the kernel ends by itself), `route` (the routing table on every system; routes added, replaced, removed on Linux), `neigh` (the neighbour table on every system; resolving as any user; pinning, announcing and probing on Linux), `ipvs` (services, destinations by direct routing, tunnel or NAT, counters, persistence, sync daemons). `iface` gains listing with kinds, and on Linux creating dummy interfaces, veth pairs and IP-in-IP tunnels, setting MTU, hardware address and up/down, and removing. Functions that need root end in `AsRoot`. `golang.org/x/net` v0.65.0, `x/sys` v0.51.0. `ping`, `dns`, `telnet`, `udp` and `web` change only in those versions.
- **v0.2.0** (all modules): `FromEnd` on `telnet`, `udp` and `web` runs, with one attempt at a time and the interval timed from the end of the previous one. A negative `ping` `Interval` floods as `ping -f`: each round once the last is answered, at most `FloodInterval` later. The ping loop reads replies before sending, so a burst to a fast host loses nothing. Go 1.27.5 and `golang.org/x/net` v0.64.0, for the Go 1.27.4 standard library's security fixes. This is the version shint v4.5.0 is built on.
- **v0.1.0** (all modules): the first release of the modules.

## Help wanted

go-net builds for AIX, Solaris, illumos, the BSDs and Android with every change, but runs its tests only on Linux, macOS and Windows. Some of it needs hardware the project does not have: Fibre Channel HBAs and SAN storage, SAS with two paths and NVMe over FC or RDMA for [multipath](multipath), and NICs and a switch with LACP for the bonds coming to [iface](iface) ([#3](https://github.com/dmartsapp/go-net/issues/3)). You can help without writing code: lend access to a machine (an ordinary user account is enough for everything but the `AsRoot` functions), lend or give hardware, or fund it with [GitHub Sponsors](https://github.com/sponsors/dmartsapp) or [PayPal](https://www.paypal.com/paypalme/farhanssiddique); the money goes to test hardware and machine time. The wiki of [shint](https://github.com/dmartsapp/shint), which is built on go-net, has the details for both: [Help wanted](https://github.com/dmartsapp/shint/wiki/Help-wanted). Write to farhansabbir@dmarts.app, and never post access details in an issue.

## Coming from go-ping

This repository was **go-ping**. go-ping v2 is still at `github.com/dmartsapp/go-ping/v2` (tags `v2.0.x`) and keeps working through GitHub's redirect. Its successor is the [ping](ping) module; [ping/README.md](ping/README.md) maps the v2 API to the new one.

## Working on it

`make check` builds, vets, tests (with the race detector) and lints every module, each on its own. The lint is golangci-lint with [gosec](https://github.com/securego/gosec), the security checks, for the Linux, macOS and Windows files each ([.golangci.yml](.golangci.yml)); CI runs the same on every push, and any finding fails it. A finding that is safe by design says why beside it, in a `//nolint:gosec` comment. On Linux, `make test-root` runs the tests that change the network, each in a network namespace of its own (sudo, and the `ip_vs` module for IPVS), and `make examples-linux` runs every example command the same way. `make api-check` compares each module's API with its latest tag (`make install-apidiff` first; see [Versions](#versions)). `make docs` builds the documentation site into `_site` from the doc comments and the `Example` functions in each module's `example_test.go`; it fails if an exported name has none, and so does `go test` in [docsite](docsite). `go.work` ties the modules together for an editor opened at the root. CI and the Makefile set `GOWORK=off`, so each module is tested as the people who use it get it. Once a day, and whenever it's started by hand (`gh workflow run vulncheck-daily.yaml`), [a workflow](.github/workflows/vulncheck-daily.yaml) runs govulncheck over every module on `main` and at its latest release tag: a vulnerability go-net's code calls gets an issue, and the report goes to Slack. `make vulncheck-daily` runs the same check here, without either. `make fuzz` runs every fuzz test - what go-net parses from others: netlink messages, and the certificate code's keys, certificates, revocation lists, requests and names - on generated input, `FUZZTIME` each (30s by default; CI runs 10s on every push). `go test` runs them over their seeds only. A failing input lands in the package's `testdata/fuzz/`: commit it with the fix. How to report a vulnerability: [SECURITY.md](SECURITY.md).
