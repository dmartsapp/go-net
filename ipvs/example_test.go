package ipvs_test

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"syscall"
	"time"

	"github.com/dmartsapp/go-net/ipvs"
)

// A load-balanced web service: a VIP, port 80, three backends reached by
// direct routing (each holds the VIP itself and answers clients directly).
func Example() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err) // modprobe ip_vs, and run as root
	}
	web := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80, Scheduler: "wrr"}
	if err := c.AddService(web); err != nil && !errors.Is(err, syscall.EEXIST) {
		log.Fatal(err)
	}
	for _, b := range []string{"10.0.0.31", "10.0.0.32", "10.0.0.33"} {
		d := ipvs.Dest{Addr: netip.MustParseAddr(b), Weight: 1}
		if err := c.AddDest(web, d); err != nil && !errors.Is(err, syscall.EEXIST) {
			log.Fatal(err)
		}
	}
}

func ExampleOpenAsRoot() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	services, err := c.Services()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(services), "virtual services")
}

func ExampleConn() {
	// One Conn for the program; safe from several goroutines.
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	done := make(chan error)
	for _, port := range []uint16{80, 443} {
		go func() {
			done <- c.AddService(ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: port})
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			log.Fatal(err)
		}
	}
}

func ExampleConn_AddService() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	// Only the address and port are needed: TCP and the kernel's scheduler.
	err = c.AddService(ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80})
	if errors.Is(err, syscall.EEXIST) {
		fmt.Println("there already")
	} else if err != nil {
		log.Fatal(err)
	}
	// Or everything said.
	dns := ipvs.Service{Addr: netip.MustParseAddr("2001:db8::53"), Protocol: ipvs.UDP, Port: 53, Scheduler: "sh", Persistence: 5 * time.Minute}
	if err := c.AddService(dns); err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_UpdateService() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	// The same service (address, protocol, port), a new scheduler and persistence.
	s := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80, Scheduler: "lc", Persistence: time.Minute}
	if err := c.UpdateService(s); err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_DelService() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	// With its destinations; one that is not there is no error.
	if err := c.DelService(ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80}); err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_Services() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	services, err := c.Services()
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range services {
		fmt.Println(s.Key(), s.Scheduler, s.Persistence)
	}
}

func ExampleConn_AddDest() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	web := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80}
	// Added at weight 0: no traffic until its checks pass.
	d := ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.31")}
	if err := c.AddDest(web, d); err != nil {
		log.Fatal(err)
	}
	// ... the backend passes its health checks:
	d.Weight = 1
	if err := c.UpdateDest(web, d); err != nil {
		log.Fatal(err)
	}
	// A backend on another network: IP-in-IP to it, port 8080.
	far := ipvs.Dest{Addr: netip.MustParseAddr("198.51.100.40"), Port: 8080, Weight: 1, Forward: ipvs.Tunnel}
	if err := c.AddDest(web, far); err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_UpdateDest() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	web := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80}
	// Drain: no new connections; the ones in progress go on.
	if err := c.UpdateDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.31"), Weight: 0}); err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_DelDest() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	web := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80}
	if err := c.DelDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.31")}); err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_Dests() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	web := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80}
	dests, err := c.Dests(web)
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range dests {
		fmt.Printf("%s:%d %s weight %d: %d active, %d connections, %d bytes\n",
			d.Addr, d.Port, d.Forward, d.Weight, d.Stats.Active, d.Stats.Conns, d.Stats.Bytes)
	}
}

func ExampleConn_Flush() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	// Every virtual service of this network namespace, as ipvsadm -C.
	if err := c.Flush(); err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_AddDaemon() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	// On every director: send this one's connections, and take in the
	// others', so a takeover keeps the connections in progress.
	for _, master := range []bool{true, false} {
		err := c.AddDaemon(ipvs.Daemon{Master: master, Interface: "eth0", SyncID: 103})
		if err != nil && !errors.Is(err, syscall.EEXIST) {
			log.Fatal(err)
		}
	}
}

func ExampleConn_Daemons() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	daemons, err := c.Daemons()
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range daemons {
		fmt.Println(d.Role(), d.Interface, d.SyncID)
	}
}

func ExampleConn_DelDaemon() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	// Stop the master, then the backup; either may not be running.
	for _, master := range []bool{true, false} {
		if err := c.DelDaemon(master); err != nil {
			log.Fatal(err)
		}
	}
}

func ExampleDaemon() {
	d := ipvs.Daemon{Master: true, Interface: "eth0", SyncID: 103}
	fmt.Println(d.Role(), d.Interface, d.SyncID)
	// Output: master eth0 103
}

func ExampleDaemon_Role() {
	fmt.Println(ipvs.Daemon{Master: true}.Role(), ipvs.Daemon{}.Role())
	// Output: master backup
}

func ExampleService() {
	s := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Scheduler: "wrr"}
	fmt.Println(s.Key())
	// Output: tcp/192.0.2.10:443
}

func ExampleService_Key() {
	// One map of desired services, keyed as IPVS identifies them.
	want := map[string]ipvs.Service{}
	for _, s := range []ipvs.Service{
		{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80},
		{Addr: netip.MustParseAddr("2001:db8::53"), Protocol: ipvs.UDP, Port: 53},
	} {
		want[s.Key()] = s
	}
	_, ok := want["udp/[2001:db8::53]:53"]
	fmt.Println(len(want), ok)
	// Output: 2 true
}

func ExampleDest() {
	// Only Addr is needed: the service's port, direct routing, weight 0.
	d := ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.31")}
	fmt.Println(d.Port, d.Forward, d.Weight)
	d = ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.32"), Port: 8080, Weight: 3, Forward: ipvs.Masquerade}
	fmt.Println(d.Port, d.Forward, d.Weight)
	// Output:
	// 0 route 0
	// 8080 masquerade 3
}

func ExampleMethod() {
	for _, m := range []ipvs.Method{ipvs.DirectRoute, ipvs.Tunnel, ipvs.Masquerade} {
		fmt.Println(m)
	}
	// Output:
	// route
	// tunnel
	// masquerade
}

func ExampleMethod_String() {
	fmt.Printf("forwarding by %s\n", ipvs.Tunnel)
	// Output: forwarding by tunnel
}

func ExampleStats() {
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		log.Fatal(err)
	}
	dests, err := c.Dests(ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80})
	if err != nil {
		log.Fatal(err)
	}
	var total ipvs.Stats
	for _, d := range dests {
		total.Conns += d.Stats.Conns
		total.Bytes += d.Stats.Bytes
		total.Active += d.Stats.Active
	}
	fmt.Printf("%d connections, %d active, %d bytes\n", total.Conns, total.Active, total.Bytes)
}

func ExampleProtoName() {
	fmt.Println(ipvs.ProtoName(ipvs.TCP), ipvs.ProtoName(ipvs.UDP), ipvs.ProtoName(ipvs.SCTP), ipvs.ProtoName(47))
	// Output: tcp udp sctp 47
}

func ExampleProtoNumber() {
	n, err := ipvs.ProtoNumber("UDP")
	fmt.Println(n, err)
	_, err = ipvs.ProtoNumber("icmp")
	fmt.Println(err != nil)
	// Output:
	// 17 <nil>
	// true
}
