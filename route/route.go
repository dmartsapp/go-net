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

// Route is one entry of the routing table, as [Table] reads it and the
// AsRoot functions take it.
type Route struct {
	// Prefix is the destination network, masked: 192.0.2.0/24, or
	// 0.0.0.0/0 and ::/0 for a default route.
	Prefix netip.Prefix

	// Gateway is the next hop; the zero netip.Addr for a network reached
	// directly (on-link). A link-local IPv6 gateway carries the interface as
	// its zone.
	Gateway netip.Addr

	// Interface is the name of the interface the route leaves by; "" for a
	// reject route.
	Interface string

	// Metric is the route's priority: lower wins between routes to the same
	// prefix. Meaningful only when HasMetric is true.
	Metric int

	// HasMetric is true when the system reports metrics: Linux and Windows
	// do, macOS and the BSDs do not (Metric is then 0).
	HasMetric bool

	// Scoped is, on macOS, a route only for traffic bound to Interface
	// (RTF_IFSCOPE), which Match takes only when nothing unscoped matches as
	// well. Always false elsewhere.
	Scoped bool

	// Reject is a route that drops what it matches (reject, blackhole,
	// unreachable or prohibit): traffic to its prefix goes nowhere.
	Reject bool
}

// Default reports whether r is a default route (0.0.0.0/0 or ::/0): its
// prefix length is 0.
func (r Route) Default() bool { return r.Prefix.Bits() == 0 }

// limitedBroadcast (255.255.255.255) has a route on every interface on macOS
// and Windows; it says nothing about where traffic goes, and is left out.
var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Match is the route that carries traffic to dst, as the system would choose
// it from routes (usually [Table]'s): the longest prefix that contains dst;
// on a tie, an unscoped route before a scoped one, then the lower metric,
// then the one listed first. With iface it looks only at the routes on that
// interface (exactly as named); with "" at all of them. A route on another
// interface is never taken. An IPv4-mapped dst counts as IPv4, and a zone is
// ignored.
//
// It reports false when no route contains dst. It ignores policy routing
// (ip rule), so on a machine with rules [Via] is the better answer.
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

// Gateway is the gateway iface (exactly as named) sends through, for IPv6 if
// v6 is true, else IPv4: the gateway of its default route with the lowest
// metric, or failing that of its route with a gateway and the lowest metric.
// Reject routes and unspecified gateways are skipped. It reports false when
// no route on iface has a gateway: a network reached directly, or an
// interface without routes. A link-local IPv6 gateway carries iface as its
// zone.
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
// reach dst, policy routing and all, found by connecting a UDP socket to
// dst's port 9, which sends nothing. It needs no privilege.
//
// It fails when the system has no route to dst (an error that wraps
// syscall.ENETUNREACH on most systems) or dst is invalid. iface is "" when the
// source address is on no interface the net package lists.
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
