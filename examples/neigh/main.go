// Command neigh shows the neigh module: the neighbour table and resolving an
// address, as any user, and - on Linux, as root - pinning entries, announcing
// an address and probing the link for who has one.
//
//	go run ./neigh table
//	go run ./neigh lookup en0 192.168.1.1
//	go run ./neigh resolve 192.168.1.1
//	sudo go run ./neigh pin eth0 192.0.2.21 52:54:00:00:00:21
//	sudo go run ./neigh unpin eth0 192.0.2.21
//	sudo go run ./neigh announce eth0 192.0.2.10
//	sudo go run ./neigh probe eth0 192.0.2.10 192.0.2.11 2001:db8::10
package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/dmartsapp/go-net/neigh"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "table":
		var table []neigh.Neighbour
		if table, err = neigh.Table(); err == nil {
			for _, n := range table {
				fmt.Println(text(n))
			}
		}
	case "lookup":
		need(args, 2)
		n, ok, lerr := neigh.Lookup(ifc(args[0]).Index, netip.MustParseAddr(args[1]))
		if lerr != nil {
			die(lerr)
		}
		if !ok {
			die(fmt.Errorf("%s has no entry on %s", args[1], args[0]))
		}
		fmt.Println(text(n))
	case "resolve":
		need(args, 1)
		n, ok, rerr := neigh.Resolve(netip.MustParseAddr(args[0]), 3*time.Second)
		if rerr != nil {
			die(rerr)
		}
		if !ok {
			die(fmt.Errorf("%s did not resolve", args[0]))
		}
		fmt.Println(text(n))
	case "pin":
		need(args, 3)
		mac, perr := net.ParseMAC(args[2])
		if perr != nil {
			die(perr)
		}
		err = neigh.PinAsRoot(ifc(args[0]).Index, netip.MustParseAddr(args[1]), mac)
	case "unpin":
		need(args, 2)
		err = neigh.UnpinAsRoot(ifc(args[0]).Index, netip.MustParseAddr(args[1]))
	case "announce":
		need(args, 2)
		i := ifc(args[0])
		err = neigh.AnnounceAsRoot(i.Index, i.HardwareAddr, netip.MustParseAddr(args[1]))
	case "probe":
		need(args, 2)
		i := ifc(args[0])
		var ips []netip.Addr
		for _, a := range args[1:] {
			ips = append(ips, netip.MustParseAddr(a))
		}
		var answered map[netip.Addr]net.HardwareAddr
		if answered, err = neigh.ProbeAllAsRoot(i.Index, i.HardwareAddr, source6(i), ips, time.Second); err == nil {
			for _, ip := range ips {
				if who, ok := answered[ip.Unmap()]; ok {
					fmt.Printf("%s\ttaken by %v\n", ip, who)
				} else {
					fmt.Printf("%s\tfree\n", ip)
				}
			}
		}
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
}

// source6 is the interface's first IPv6 address, which neighbour solicitations
// are sent from; unset if it has none.
func source6(i *net.Interface) netip.Addr {
	addrs, _ := i.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Is6() && !ip.Is4In6() {
				return ip
			}
		}
	}
	return netip.Addr{}
}

func text(n neigh.Neighbour) string {
	s := fmt.Sprintf("%s dev %s", n.Addr, n.Interface)
	if n.MAC != nil {
		s += " lladdr " + n.MAC.String()
	}
	if n.Router {
		s += " router"
	}
	if n.State != 0 {
		s += " " + n.State.String()
	}
	return s
}

func ifc(name string) *net.Interface {
	i, err := net.InterfaceByName(name)
	if err != nil {
		die(err)
	}
	return i
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: neigh table | lookup IFACE IP | resolve IP | pin IFACE IP MAC | unpin IFACE IP |\n"+
		"       announce IFACE IP | probe IFACE IP...")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
