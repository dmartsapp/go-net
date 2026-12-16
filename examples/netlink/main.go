//go:build linux

// Command netlink shows the netlink module, the plumbing under addr, iface,
// route, neigh and ipvs: a raw dump of the kernel's interfaces, and a generic
// netlink family looked up by name. Linux only; any user.
//
//	go run ./netlink links
//	go run ./netlink family nlctrl
//	go run ./netlink family IPVS      # once the ip_vs module is loaded
package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/dmartsapp/go-net/netlink"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "links":
		msgs, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_GETLINK, Flags: netlink.FlagDump, Body: make([]byte, syscall.SizeofIfInfomsg)})
		if err != nil {
			die(err)
		}
		for _, m := range msgs {
			if m.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
				continue
			}
			index := int32(netlink.Uint32(m.Data[4:8])) //nolint:gosec // G115: ifi_index is a C int, read back as one
			attrs := netlink.ParseAttrs(m.Data[syscall.SizeofIfInfomsg:])
			name, mtu := "", uint32(0)
			for _, a := range attrs {
				switch a.Type {
				case syscall.IFLA_IFNAME:
					name = netlink.String(a.Data)
				case syscall.IFLA_MTU:
					mtu = netlink.Uint32(a.Data)
				}
			}
			fmt.Printf("%d\t%s\tmtu %d\t%d attributes\n", index, name, mtu, len(attrs))
		}
	case "family":
		if len(os.Args) < 3 {
			usage()
		}
		g, err := netlink.GenlFamily(os.Args[2], 1)
		if err != nil {
			die(err)
		}
		fmt.Printf("%s: family ID %#x\n", os.Args[2], g.ID)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: netlink links | family NAME")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "netlink:", err)
	os.Exit(1)
}
