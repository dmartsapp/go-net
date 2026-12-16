// Command ipvs shows the ipvs module: programming Linux's in-kernel load
// balancer, as root. Every command needs the ip_vs module (modprobe ip_vs).
//
// A service is VIP:PORT - TCP and the kernel's scheduler unless proto= and
// sched= say; a destination is an address - the service's port, weight 1 (on
// add-dest) and direct routing unless ADDR:PORT, weight= and via= say.
//
//	sudo go run ./ipvs add-service 192.0.2.10:80
//	sudo go run ./ipvs add-service 192.0.2.10:53 proto=udp sched=sh persist=300s
//	sudo go run ./ipvs add-dest 192.0.2.10:80 10.0.0.21
//	sudo go run ./ipvs add-dest 192.0.2.10:80 10.0.0.22:8080 weight=3 via=tunnel
//	sudo go run ./ipvs update-dest 192.0.2.10:80 10.0.0.21 weight=0       # drain
//	sudo go run ./ipvs update-service 192.0.2.10:80 sched=rr
//	sudo go run ./ipvs list
//	sudo go run ./ipvs del-dest 192.0.2.10:80 10.0.0.22:8080
//	sudo go run ./ipvs del-service 192.0.2.10:80
//	sudo go run ./ipvs start-sync master eth0 42
//	sudo go run ./ipvs daemons
//	sudo go run ./ipvs stop-sync master
//	sudo go run ./ipvs flush
package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dmartsapp/go-net/ipvs"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args, opts := split(os.Args[2:])
	c, err := ipvs.OpenAsRoot()
	if err != nil {
		die(err)
	}
	switch os.Args[1] {
	case "list":
		var svcs []ipvs.Service
		if svcs, err = c.Services(); err == nil {
			for _, s := range svcs {
				fmt.Printf("%s %s", s.Key(), s.Scheduler)
				if s.Persistence > 0 {
					fmt.Printf(" persistent %s", s.Persistence)
				}
				fmt.Println()
				ds, derr := c.Dests(s)
				if derr != nil {
					die(derr)
				}
				for _, d := range ds {
					fmt.Printf("  -> %s %s weight %d  conns %d active %d inactive %d  in %d pkts %d bytes\n",
						netip.AddrPortFrom(d.Addr, d.Port), d.Forward, d.Weight, d.Stats.Conns, d.Stats.Active, d.Stats.Inactive, d.Stats.Packets, d.Stats.Bytes)
				}
			}
		}
	case "add-service", "update-service":
		need(args, 1)
		if os.Args[1] == "add-service" {
			err = c.AddService(service(args[0], opts))
		} else {
			err = c.UpdateService(service(args[0], opts))
		}
	case "del-service":
		need(args, 1)
		err = c.DelService(service(args[0], opts))
	case "add-dest", "update-dest", "del-dest":
		need(args, 2)
		s, d := service(args[0], opts), dest(args[1], opts)
		if _, given := opts["weight"]; !given && os.Args[1] == "add-dest" {
			d.Weight = 1 // the library takes 0 as 0: no connections
		}
		switch os.Args[1] {
		case "add-dest":
			err = c.AddDest(s, d)
		case "update-dest":
			err = c.UpdateDest(s, d)
		default:
			err = c.DelDest(s, d)
		}
	case "flush":
		err = c.Flush()
	case "start-sync":
		need(args, 3)
		id, perr := strconv.ParseUint(args[2], 10, 32)
		if perr != nil {
			die(perr)
		}
		err = c.AddDaemon(ipvs.Daemon{Master: args[0] == "master", Interface: args[1], SyncID: uint32(id)})
	case "stop-sync":
		need(args, 1)
		err = c.DelDaemon(args[0] == "master")
	case "daemons":
		var ds []ipvs.Daemon
		if ds, err = c.Daemons(); err == nil {
			for _, d := range ds {
				fmt.Printf("%s on %s, sync ID %d\n", d.Role(), d.Interface, d.SyncID)
			}
		}
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
}

// split separates the key=value options from the other arguments.
func split(words []string) (args []string, opts map[string]string) {
	opts = map[string]string{}
	for _, w := range words {
		if k, v, ok := strings.Cut(w, "="); ok {
			opts[k] = v
		} else {
			args = append(args, w)
		}
	}
	return args, opts
}

// service is VIP:PORT, with proto=, sched= and persist= if given.
func service(vipPort string, opts map[string]string) ipvs.Service {
	ap, err := netip.ParseAddrPort(vipPort)
	if err != nil {
		die(fmt.Errorf("%q: a service is VIP:PORT ([v6]:PORT): %w", vipPort, err))
	}
	s := ipvs.Service{Addr: ap.Addr(), Port: ap.Port(), Scheduler: opts["sched"]}
	if p, ok := opts["proto"]; ok {
		if s.Protocol, err = ipvs.ProtoNumber(p); err != nil {
			die(err)
		}
	}
	if p, ok := opts["persist"]; ok {
		if s.Persistence, err = time.ParseDuration(p); err != nil {
			die(err)
		}
	}
	return s
}

// dest is ADDR or ADDR:PORT, with weight= and via= if given.
func dest(a string, opts map[string]string) ipvs.Dest {
	var d ipvs.Dest
	if ap, err := netip.ParseAddrPort(a); err == nil {
		d.Addr, d.Port = ap.Addr(), ap.Port()
	} else {
		d.Addr = netip.MustParseAddr(a)
	}
	if w, ok := opts["weight"]; ok {
		n, err := strconv.ParseUint(w, 10, 32)
		if err != nil {
			die(err)
		}
		d.Weight = uint32(n)
	}
	if v, ok := opts["via"]; ok {
		d.Forward = method(v)
	}
	return d
}

func method(s string) ipvs.Method {
	switch s {
	case "route":
		return ipvs.DirectRoute
	case "tunnel":
		return ipvs.Tunnel
	case "masquerade", "nat":
		return ipvs.Masquerade
	}
	die(fmt.Errorf("%q is not route, tunnel or masquerade", s))
	return 0
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ipvs list | add-service|update-service|del-service VIP:PORT [proto=P sched=S persist=D] |\n"+
		"       add-dest|update-dest|del-dest VIP:PORT ADDR[:PORT] [weight=N via=route|tunnel|masquerade] [proto=P] |\n"+
		"       flush | start-sync master|backup IFACE ID | stop-sync master|backup | daemons")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
