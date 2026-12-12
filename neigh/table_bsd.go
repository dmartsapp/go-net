//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package neigh

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// llinfo is the routing-socket sysctl for link-layer entries: NET_RT_FLAGS
// with RTF_LLINFO, asked once per address family.
var llinfo = xroute.RIBType(unix.NET_RT_FLAGS)

// Table reads the neighbour table of macOS and the BSDs the way their own
// arp(8) and ndp(8) do: a routing-socket sysctl per family for the link-layer
// entries, whose gateway is the hardware address learned for the destination.
// (A plain routing table dump is not enough: FreeBSD keeps these entries out of
// it.) Any user may read it. The system keeps no state words here, so State
// is 0.
func Table() ([]Neighbour, error) {
	var msgs []xroute.Message
	for _, af := range []int{syscall.AF_INET, syscall.AF_INET6} {
		rib, err := xroute.FetchRIB(af, llinfo, unix.RTF_LLINFO)
		if err != nil {
			if af == syscall.AF_INET6 && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.ENOENT)) {
				continue // a kernel built without IPv6
			}
			return nil, fmt.Errorf("neigh: reading the neighbour table: %w", err)
		}
		m, err := xroute.ParseRIB(llinfo, rib)
		if err != nil {
			return nil, fmt.Errorf("neigh: reading the neighbour table: %w", err)
		}
		msgs = append(msgs, m...)
	}
	ifaces := map[int]bsdIface{}
	if list, err := net.Interfaces(); err == nil {
		for _, i := range list {
			ifaces[i.Index] = bsdIface{i.Name, i.Flags&net.FlagLoopback != 0}
		}
	}
	local := map[netip.Addr]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					local[ip.Unmap().WithZone("")] = true
				}
			}
		}
	}
	return bsdNeighbours(msgs, ifaces, local), nil
}

type bsdIface struct {
	name     string
	loopback bool
}

// bsdNeighbours turns the link-layer entries into neighbours. It leaves out
// what is not a neighbour: an entry on a loopback interface, a multicast
// destination, the broadcast MAC, and this machine's own addresses (FreeBSD
// lists each as a permanent entry).
func bsdNeighbours(msgs []xroute.Message, ifaces map[int]bsdIface, local map[netip.Addr]bool) []Neighbour {
	var out []Neighbour
	for _, m := range msgs {
		rm, ok := m.(*xroute.RouteMessage)
		if !ok || rm.Flags&unix.RTF_LLINFO == 0 || len(rm.Addrs) <= unix.RTAX_GATEWAY || ifaces[rm.Index].loopback {
			continue
		}
		dst, ok := routeAddr(rm.Addrs[unix.RTAX_DST])
		link, isLink := rm.Addrs[unix.RTAX_GATEWAY].(*xroute.LinkAddr)
		if !ok || !isLink || dst.IsMulticast() || isBroadcastMAC(link.Addr) || local[dst.WithZone("")] {
			continue
		}
		out = append(out, Neighbour{Addr: dst, MAC: hardware(link.Addr), Index: rm.Index, Interface: ifaces[rm.Index].name})
	}
	return out
}

func routeAddr(a xroute.Addr) (netip.Addr, bool) {
	switch v := a.(type) {
	case *xroute.Inet4Addr:
		return netip.AddrFrom4(v.IP), true
	case *xroute.Inet6Addr:
		ip := netip.AddrFrom16(v.IP)
		if v.ZoneID != 0 && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
			if ifc, err := net.InterfaceByIndex(v.ZoneID); err == nil {
				ip = ip.WithZone(ifc.Name)
			}
		}
		return ip, true
	}
	return netip.Addr{}, false
}
