// Command ipvs shows the ipvs module: programming Linux's in-kernel load
// balancer, as root. Every command needs the ip_vs module (modprobe ip_vs).
//
//	sudo go run ./ipvs add-service tcp 192.0.2.10 80 wrr
//	sudo go run ./ipvs add-dest tcp 192.0.2.10 80 10.0.0.21 80 3 route
//	sudo go run ./ipvs add-dest tcp 192.0.2.10 80 10.0.0.22 80 1 tunnel
//	sudo go run ./ipvs update-dest tcp 192.0.2.10 80 10.0.0.21 80 0 route
//	sudo go run ./ipvs update-service tcp 192.0.2.10 80 rr 300s
//	sudo go run ./ipvs list
//	sudo go run ./ipvs del-dest tcp 192.0.2.10 80 10.0.0.22 80
//	sudo go run ./ipvs del-service tcp 192.0.2.10 80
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
	"time"

	"github.com/dmartsapp/go-net/ipvs"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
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
		need(args, 3)
		s := service(args)
		if len(args) > 3 {
			s.Scheduler = args[3]
		}
		if len(args) > 4 {
			s.Persistence, _ = time.ParseDuration(args[4])
		}
		if os.Args[1] == "add-service" {
			err = c.AddService(s)
		} else {
			err = c.UpdateService(s)
		}
	case "del-service":
		need(args, 3)
		err = c.DelService(service(args))
	case "add-dest", "update-dest", "del-dest":
		need(args, 5)
		port, _ := strconv.Atoi(args[4])
		d := ipvs.Dest{Addr: netip.MustParseAddr(args[3]), Port: uint16(port)}
		if len(args) > 5 {
			w, _ := strconv.Atoi(args[5])
			d.Weight = uint32(w)
		}
		if len(args) > 6 {
			d.Forward = method(args[6])
		}
		switch os.Args[1] {
		case "add-dest":
			err = c.AddDest(service(args), d)
		case "update-dest":
			err = c.UpdateDest(service(args), d)
		default:
			err = c.DelDest(service(args), d)
		}
	case "flush":
		err = c.Flush()
	case "start-sync":
		need(args, 3)
		id, _ := strconv.Atoi(args[2])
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

func service(args []string) ipvs.Service {
	proto, err := ipvs.ProtoNumber(args[0])
	if err != nil {
		die(err)
	}
	port, _ := strconv.Atoi(args[2])
	return ipvs.Service{Protocol: proto, Addr: netip.MustParseAddr(args[1]), Port: uint16(port)}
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
	fmt.Fprintln(os.Stderr, "usage: ipvs list | add-service|update-service PROTO VIP PORT [SCHED [PERSISTENCE]] | del-service PROTO VIP PORT |\n"+
		"       add-dest|update-dest PROTO VIP PORT ADDR PORT [WEIGHT [route|tunnel|masquerade]] | del-dest PROTO VIP PORT ADDR PORT |\n"+
		"       flush | start-sync master|backup IFACE ID | stop-sync master|backup | daemons")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
