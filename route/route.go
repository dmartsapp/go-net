// Package route reads this machine's routing table - on Linux, macOS, the BSDs
// and Windows, as any user - and answers which route carries traffic to an
// address, and which gateway an interface sends through. It sends nothing.
//
// On Linux it also adds, replaces and removes routes. Those functions - and
// only those - end in AsRoot: they need root (CAP_NET_ADMIN). On other systems
// they return an error that wraps errors.ErrUnsupported.
//
//	table, err := route.Table()
//	if err != nil {
//		return err
//	}
//	r, ok := route.Match(table, netip.MustParseAddr("1.1.1.1"), "")
//	gw, ok := route.Gateway(table, "eth0", false) // eth0's IPv4 gateway
package route

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
)

// Route is one entry of the routing table.
type Route struct {
	Prefix    netip.Prefix // the destination network, masked; /0 for a default route
	Gateway   netip.Addr   // the next hop; not valid for a network reached directly
	Interface string       // the interface it leaves by; "" for a reject route
	Metric    int
	HasMetric bool // the system reports metrics (macOS and the BSDs do not)
	Scoped    bool // macOS: only for traffic bound to Interface (RTF_IFSCOPE)
	Reject    bool // drops what it matches (reject, blackhole, unreachable)
}

// Default is whether r is a default route.
func (r Route) Default() bool { return r.Prefix.Bits() == 0 }

// limitedBroadcast (255.255.255.255) has a route on every interface on macOS
// and Windows; it says nothing about where traffic goes, and is left out.
var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Match is the route that carries traffic to dst: the longest prefix that
// contains it - unscoped before scoped and the lower metric on a tie - among
// the routes on iface, or among all of them when iface is "". A route on
// another interface is never taken.
func Match(routes []Route, dst netip.Addr, iface string) (Route, bool) {
	dst = dst.Unmap().WithZone("")
	var best Route
	found := false
	for _, r := range routes {
		if !r.Prefix.Contains(dst) || (iface != "" && r.Interface != iface) {
			continue
		}
		if !found || better(r, best) {
			best, found = r, true
		}
	}
	return best, found
}

func better(a, b Route) bool {
	if a.Prefix.Bits() != b.Prefix.Bits() {
		return a.Prefix.Bits() > b.Prefix.Bits()
	}
	if a.Scoped != b.Scoped {
		return !a.Scoped
	}
	return a.Metric < b.Metric
}

// Gateway is the gateway iface sends through, for IPv6 if v6, else IPv4: its
// default route's, or failing that the first route on it that has one.
func Gateway(routes []Route, iface string, v6 bool) (netip.Addr, bool) {
	var other netip.Addr
	sorted := slices.Clone(routes)
	slices.SortStableFunc(sorted, func(a, b Route) int { return cmp.Compare(a.Metric, b.Metric) })
	for _, r := range sorted {
		if r.Interface != iface || r.Reject || !r.Gateway.IsValid() || r.Gateway.IsUnspecified() || r.Prefix.Addr().Is6() != v6 {
			continue
		}
		if r.Default() {
			return r.Gateway, true
		}
		if !other.IsValid() {
			other = r.Gateway
		}
	}
	return other, other.IsValid()
}

// Via is the interface and source address the system itself would use to
// reach dst, found by connecting a UDP socket - which sends nothing.
func Via(dst netip.Addr) (iface string, source netip.Addr, err error) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 9)))
	if err != nil {
		return "", netip.Addr{}, err
	}
	defer func() { _ = conn.Close() }()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	return interfaceOf(local), local, nil
}

// interfaceOf is the name of the interface that has address a, or "".
func interfaceOf(a netip.Addr) string {
	list, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range list {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, x := range addrs {
			if ipnet, ok := x.(*net.IPNet); ok {
				if b, ok := netip.AddrFromSlice(ipnet.IP); ok && b.Unmap() == a.WithZone("") {
					return ifc.Name
				}
			}
		}
	}
	return ""
}
