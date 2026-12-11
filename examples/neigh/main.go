// Command neigh shows the neigh module: the neighbour table and resolving an
// address, as any user, and - on Linux, as root - pinning entries, announcing
// an address and probing the link for who has one.
//
// The address is all it needs: the interface is the one that has it or leads
// to it, and its MAC and IPv6 source are the interface's. on=NAME, mac=MAC
// and source=ADDR override them.
//
//	go run ./neigh table
//	go run ./neigh lookup 192.168.1.1
//	go run ./neigh resolve 192.168.1.1
//	sudo go run ./neigh pin 192.168.1.21 52:54:00:00:00:21
//	sudo go run ./neigh unpin 192.168.1.21
//	sudo go run ./neigh announce 192.168.1.10                  # an address this machine has
//	sudo go run ./neigh announce 192.0.2.10 on=eth0            # a VIP held elsewhere (a dummy)
//	sudo go run ./neigh probe 192.168.1.10 192.168.1.11 2001:db8::10
package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/dmartsapp/go-net/neigh"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args, opts := split(os.Args[2:])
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
		need(args, 1)
		n, ok, lerr := neigh.Lookup(netip.MustParseAddr(args[0]), opts...)
		if lerr != nil {
			die(lerr)
		}
		if !ok {
			die(fmt.Errorf("%s has no entry", args[0]))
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
		need(args, 2)
		err = neigh.PinAsRoot(netip.MustParseAddr(args[0]), mac(args[1]), opts...)
	case "unpin":
		need(args, 1)
		err = neigh.UnpinAsRoot(netip.MustParseAddr(args[0]), opts...)
	case "announce":
		need(args, 1)
		err = neigh.AnnounceAsRoot(netip.MustParseAddr(args[0]), opts...)
	case "probe":
		need(args, 1)
		var ips []netip.Addr
		for _, a := range args {
			ips = append(ips, netip.MustParseAddr(a))
		}
		var answered map[netip.Addr]net.HardwareAddr
		if answered, err = neigh.ProbeAllAsRoot(ips, time.Second, opts...); err == nil {
			for _, ip := range ips {
				if who, ok := answered[ip.Unmap().WithZone("")]; ok {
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

// split separates the options - on=NAME, mac=MAC, source=ADDR - from the
// other arguments.
func split(words []string) (args []string, opts []neigh.Option) {
	for _, w := range words {
		k, v, _ := strings.Cut(w, "=")
		switch k {
		case "on":
			opts = append(opts, neigh.On(v))
		case "mac":
			opts = append(opts, neigh.MAC(mac(v)))
		case "source":
			opts = append(opts, neigh.Source(netip.MustParseAddr(v)))
		default:
			args = append(args, w)
		}
	}
	return args, opts
}

func mac(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		die(err)
	}
	return m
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

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: neigh table | lookup IP | resolve IP | pin IP MAC | unpin IP | announce IP | probe IP...\n"+
		"options, anywhere: on=NAME mac=MAC source=ADDR")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
