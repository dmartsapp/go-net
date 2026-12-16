// Command addr shows the addr module: listing addresses as any user and - on
// Linux, as root - adding, leasing and removing them. The address is all it
// needs: the interface is the one that has it, or the one on its network;
// on=NAME says when neither does (a /32 VIP on a dummy interface).
//
//	go run ./addr list
//	sudo go run ./addr add 10.0.0.50/24                        # on the interface on 10.0.0.0/24
//	sudo go run ./addr add 192.0.2.10/32 on=vip0 label=vip     # vip0:vip
//	sudo go run ./addr put 192.0.2.11/32 30s on=vip0           # gone 30 s after the last put
//	sudo go run ./addr put 192.0.2.11/32 30s                   # renewed: it is on vip0 now
//	sudo go run ./addr put-all 30s 192.0.2.12/32 192.0.2.13/32 on=vip0
//	sudo go run ./addr delete 192.0.2.10                       # wherever it is
package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dmartsapp/go-net/addr"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args, opts := split(os.Args[2:])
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
				fmt.Printf("%s\t%s\t%s\tflags %#x\t%s\n", a.Interface, a.Prefix, dash(a.Label), a.Flags, life)
			}
		}
	case "add":
		need(args, 1)
		err = addr.AddAsRoot(netip.MustParsePrefix(args[0]), opts...)
	case "put":
		need(args, 2)
		err = addr.PutAsRoot(netip.MustParsePrefix(args[0]), duration(args[1]), opts...)
	case "put-all":
		need(args, 2)
		var ps []netip.Prefix
		for _, p := range args[1:] {
			ps = append(ps, netip.MustParsePrefix(p))
		}
		var failed map[netip.Addr]error
		if failed, err = addr.PutAllAsRoot(ps, duration(args[0]), opts...); err == nil {
			for a, e := range failed {
				fmt.Printf("%s: %v\n", a, e)
			}
			fmt.Printf("%d put, %d failed\n", len(ps)-len(failed), len(failed))
		}
	case "delete":
		need(args, 1)
		err = addr.DeleteAsRoot(netip.MustParseAddr(args[0]), opts...)
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
}

// split separates the options - on=NAME, label=L, proto=N, nodad - from the
// other arguments. IPv6 addresses get NoDAD unless dad is given: usable at once.
func split(words []string) (args []string, opts []addr.Option) {
	dad := false
	for _, w := range words {
		k, v, _ := strings.Cut(w, "=")
		switch k {
		case "on":
			opts = append(opts, addr.On(v))
		case "label":
			opts = append(opts, addr.Label(v))
		case "proto":
			n, err := strconv.ParseUint(v, 10, 8)
			if err != nil {
				die(err)
			}
			opts = append(opts, addr.Proto(uint8(n)))
		case "dad":
			dad = true
		default:
			args = append(args, w)
		}
	}
	if !dad {
		opts = append(opts, addr.NoDAD)
	}
	return args, opts
}

func duration(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		die(err)
	}
	return d
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: addr list | add PREFIX | put PREFIX LIFETIME | put-all LIFETIME PREFIX... | delete ADDR\n"+
		"options, anywhere: on=NAME label=L proto=N dad")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
