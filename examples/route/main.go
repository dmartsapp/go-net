// Command route shows the route module: reading the routing table and asking
// which route and gateway carry traffic, as any user, and - on Linux, as root -
// adding, replacing and removing routes.
//
//	go run ./route table
//	go run ./route match 1.1.1.1
//	go run ./route match 1.1.1.1 en0
//	go run ./route gateway en0          # add -6 for IPv6
//	go run ./route via 2606:4700:4700::1111
//	sudo go run ./route add 10.99.0.0/16 via 192.0.2.254 dev eth0 metric 50
//	sudo go run ./route replace 10.99.0.0/16 via 192.0.2.253 dev eth0 metric 50
//	sudo go run ./route add 10.66.0.0/16 reject
//	sudo go run ./route delete 10.99.0.0/16 via 192.0.2.253 dev eth0 metric 50
package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"

	"github.com/dmartsapp/go-net/route"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "table":
		var rs []route.Route
		if rs, err = route.Table(); err == nil {
			for _, r := range rs {
				fmt.Println(text(r))
			}
		}
	case "match":
		need(args, 1)
		ifc := ""
		if len(args) > 1 {
			ifc = args[1]
		}
		rs, terr := route.Table()
		if terr != nil {
			die(terr)
		}
		if r, ok := route.Match(rs, netip.MustParseAddr(args[0]), ifc); ok {
			fmt.Println(text(r))
		} else {
			die(fmt.Errorf("no route to %s", args[0]))
		}
	case "gateway":
		need(args, 1)
		rs, terr := route.Table()
		if terr != nil {
			die(terr)
		}
		if gw, ok := route.Gateway(rs, args[0], len(args) > 1 && args[1] == "-6"); ok {
			fmt.Println(gw)
		} else {
			die(fmt.Errorf("%s has no gateway", args[0]))
		}
	case "via":
		need(args, 1)
		var name string
		var src netip.Addr
		if name, src, err = route.Via(netip.MustParseAddr(args[0])); err == nil {
			fmt.Printf("dev %s src %s\n", name, src)
		}
	case "add", "replace", "delete":
		need(args, 1)
		r := parse(args)
		switch os.Args[1] {
		case "add":
			err = route.AddAsRoot(r)
		case "replace":
			err = route.ReplaceAsRoot(r)
		default:
			err = route.DeleteAsRoot(r)
		}
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
}

// parse reads "PREFIX [via GW] [dev IFACE] [metric N] [reject]", as ip route does.
func parse(args []string) route.Route {
	r := route.Route{Prefix: netip.MustParsePrefix(args[0])}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "reject":
			r.Reject = true
			continue
		case "via", "dev", "metric":
		default:
			usage()
		}
		if i+1 >= len(args) {
			usage()
		}
		switch args[i] {
		case "via":
			r.Gateway = netip.MustParseAddr(args[i+1])
		case "dev":
			r.Interface = args[i+1]
		case "metric":
			r.Metric, _ = strconv.Atoi(args[i+1])
			r.HasMetric = true
		}
		i++
	}
	return r
}

func text(r route.Route) string {
	s := r.Prefix.String()
	if r.Reject {
		return s + " reject"
	}
	if r.Gateway.IsValid() {
		s += " via " + r.Gateway.String()
	}
	if r.Interface != "" {
		s += " dev " + r.Interface
	}
	if r.HasMetric {
		s += " metric " + strconv.Itoa(r.Metric)
	}
	if r.Scoped {
		s += " scoped"
	}
	return s
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: route table | match DST [IFACE] | gateway IFACE [-6] | via DST |\n"+
		"       add|replace|delete PREFIX [via GW] [dev IFACE] [metric N] [reject]")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
