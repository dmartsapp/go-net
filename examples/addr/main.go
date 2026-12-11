// Command addr shows the addr module: listing addresses as any user and - on
// Linux, as root - adding, leasing and removing them.
//
//	go run ./addr list
//	sudo go run ./addr add vip0 192.0.2.10/32
//	sudo go run ./addr put vip0 192.0.2.11/32 30s      # gone 30 s after the last put
//	sudo go run ./addr put-all vip0 30s 192.0.2.12/32 192.0.2.13/32
//	sudo go run ./addr delete vip0 192.0.2.10/32
package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/dmartsapp/go-net/addr"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "list":
		var list []addr.Addr
		if list, err = addr.List(); err == nil {
			for _, a := range list {
				life := "forever"
				if a.Lifetime > 0 {
					life = a.Lifetime.String()
				}
				fmt.Printf("%d\t%s\t%s\tflags %#x\t%s\n", a.Index, a.Prefix, label(a.Label), a.Flags, life)
			}
		}
	case "add":
		need(args, 2)
		err = addr.AddAsRoot(index(args[0]), netip.MustParsePrefix(args[1]), addr.Options{Flags: addr.NoDAD})
	case "put":
		need(args, 3)
		err = addr.PutAsRoot(index(args[0]), netip.MustParsePrefix(args[1]), addr.Options{Flags: addr.NoDAD}, duration(args[2]))
	case "put-all":
		need(args, 3)
		var leases []addr.Lease
		for _, p := range args[2:] {
			leases = append(leases, addr.Lease{Index: index(args[0]), Prefix: netip.MustParsePrefix(p), Options: addr.Options{Flags: addr.NoDAD}})
		}
		var failed map[netip.Addr]error
		if failed, err = addr.PutAllAsRoot(leases, duration(args[1])); err == nil {
			for a, e := range failed {
				fmt.Printf("%s: %v\n", a, e)
			}
			fmt.Printf("%d put, %d failed\n", len(leases)-len(failed), len(failed))
		}
	case "delete":
		need(args, 2)
		err = addr.DeleteAsRoot(index(args[0]), netip.MustParsePrefix(args[1]))
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
}

func index(name string) int {
	i, err := net.InterfaceByName(name)
	if err != nil {
		die(err)
	}
	return i.Index
}

func duration(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		die(err)
	}
	return d
}

func label(l string) string {
	if l == "" {
		return "-"
	}
	return l
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: addr list | add IFACE PREFIX | put IFACE PREFIX LIFETIME | put-all IFACE LIFETIME PREFIX... | delete IFACE PREFIX")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
