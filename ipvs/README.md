# ipvs

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/ipvs.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/ipvs)

Programs IPVS, Linux's in-kernel load balancer, over its generic netlink interface, without ipvsadm. It covers virtual services, their destinations (backends) with each one's counters, and the connection-synchronisation daemons that let a standby director take over connections in progress. Part of [go-net](https://github.com/dmartsapp/go-net); what [theLB](https://github.com/dmartsapp/thelb)'s data plane runs. Depends on go-net's [netlink](../netlink).

```bash
go get github.com/dmartsapp/go-net/ipvs@latest
```

## Privileges

IPVS answers only root, even to list, and only root of the machine: root inside a user namespace (`unshare -r`) is refused. So everything goes through a `Conn`, and the only way to get one is **`OpenAsRoot`**. It needs root (CAP_NET_ADMIN, in the initial user namespace) and the `ip_vs` kernel module (`modprobe ip_vs`). On other systems it returns an error that wraps `errors.ErrUnsupported`.

## Services and destinations

```go
import "github.com/dmartsapp/go-net/ipvs"

c, err := ipvs.OpenAsRoot()
if err != nil {
	return err
}

// An address and a port: TCP and the kernel's scheduler (wlc).
web := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80}
err = c.AddService(web) // syscall.EEXIST if it is there

// Or everything said.
dns := ipvs.Service{
	Addr:        netip.MustParseAddr("192.0.2.10"),
	Protocol:    ipvs.UDP,        // ipvs.TCP (the default), ipvs.SCTP; ipvs.ProtoNumber("udp")
	Port:        53,
	Scheduler:   "sh",            // rr, wrr, lc, wlc, sh, mh, ...; "" is wlc
	Persistence: 5 * time.Minute, // a client's connections stay on one destination; 0: none
}
err = c.AddService(dns)

// An address and a weight: the service's port, direct routing. Weight 0 takes
// no connections: add a backend at 0 and raise it once its checks pass.
err = c.AddDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.21"), Weight: 1})
err = c.AddDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.22"), Weight: 3, Forward: ipvs.Tunnel})
err = c.AddDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.23"), Port: 8080, Weight: 1, Forward: ipvs.Masquerade})

err = c.UpdateDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.21")}) // weight 0 here drains: no new connections
err = c.UpdateService(web) // the scheduler and persistence
err = c.DelDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.22")}) // gone already: fine
err = c.DelService(web)                                                  // and its destinations; gone already: fine
err = c.Flush()                                                          // every service, as ipvsadm -C
```

How a destination is reached (`Dest.Forward`):

| Method | IPVS rewrites | The backend | Replies |
|---|---|---|---|
| `DirectRoute` | the frame's destination MAC | is on the director's network and holds the VIP on a NOARP interface (go-net/iface `AddDummyAsRoot(..., iface.NoARP)`) | go to the client directly |
| `Tunnel` | wraps each packet in IP-in-IP | unwraps it (go-net/iface `AddIPIPExternalAsRoot`) and holds the VIP | go to the client directly |
| `Masquerade` | the destination address (NAT) | needs nothing | must come back through the director |

## Reading, with counters

```go
svcs, err := c.Services() // firewall-mark services, which this package does not make, are left out
for _, s := range svcs {
	fmt.Println(s.Key(), s.Scheduler, s.Persistence) // "tcp/192.0.2.10:80"
	dests, _ := c.Dests(s)
	for _, d := range dests {
		fmt.Println(d.Addr, d.Port, d.Forward, d.Weight,
			d.Stats.Conns, d.Stats.Active, d.Stats.Inactive, d.Stats.Packets, d.Stats.Bytes)
	}
}
```

`Stats` holds the connections scheduled to the destination, the packets and bytes forwarded to it, the connections established now (`Active`) and still tracked (`Inactive`), and the persistence templates pointing at it (`Persistent`). `OutPackets` and `OutBytes` count replies, which only `Masquerade` sees.

## Connection synchronisation

```go
err := c.AddDaemon(ipvs.Daemon{Master: true, Interface: "eth0", SyncID: 42}) // send this namespace's connections
err = c.AddDaemon(ipvs.Daemon{Interface: "eth0", SyncID: 42})                // take in SyncID 42's
ds, err := c.Daemons()
err = c.DelDaemon(true) // stop the master; false: the backup. Not running: fine
```

A master sends by multicast on its interface (224.0.0.81, UDP port 8848, TTL 1), and a backup takes in those of its sync ID. A director that takes the VIPs over then already knows where every connection in progress goes. One master and one backup may run per network namespace. Starting one that runs is `syscall.EEXIST`.

## Tests

`go test ./...` runs as any user on every system. The tests that program IPVS need root itself and the `ip_vs` module, and run in a network namespace of their own, so this machine's IPVS is not touched: `sudo go test ./...`. As any user (or root of a user namespace) they skip.
