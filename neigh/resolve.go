package neigh

import (
	"net"
	"net/netip"
	"time"
)

// Resolve has the system resolve ip - by ARP for IPv4, neighbour discovery for
// IPv6, as it would for any traffic - and returns the entry it learned, waiting
// up to wait. It needs no privileges, on any system: it sends one empty UDP
// datagram to ip's discard port (9), which nothing has to answer; the system
// resolves the address to send it.
//
// ok is false when the address did not resolve in time: no one on the link
// has it, or it is not on a network this machine is on - the system resolves
// only neighbours, and for an address beyond a router resolves the router.
// A link-local IPv6 address needs its zone (fe80::1%eth0).
func Resolve(ip netip.Addr, wait time.Duration) (Neighbour, bool, error) {
	if !ip.IsValid() {
		return Neighbour{}, false, errInvalid
	}
	ip = ip.Unmap()
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 9)))
	if err != nil {
		return Neighbour{}, false, err
	}
	defer func() { _ = conn.Close() }()
	index := indexOf(conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), ip)
	deadline := time.Now().Add(wait)
	for sent := 0; ; sent++ {
		if sent == 0 || sent == 10 { // and once more, a while later: one datagram can be dropped while resolving
			_, _ = conn.Write(nil)
		}
		n, ok, err := lookupAny(index, ip)
		if err != nil {
			return Neighbour{}, false, err
		}
		if ok && n.MAC != nil && n.State.Usable() {
			return n, true, nil
		}
		if time.Now().After(deadline) {
			return n, false, nil
		}
		time.Sleep(min(50*time.Millisecond, time.Until(deadline)+time.Millisecond))
	}
}

// lookupAny is Lookup on the interface, or - when it is not known - on any.
func lookupAny(index int, ip netip.Addr) (Neighbour, bool, error) {
	if index != 0 {
		return Lookup(index, ip)
	}
	table, err := Table()
	if err != nil {
		return Neighbour{}, false, err
	}
	want := ip.WithZone("")
	for _, n := range table {
		if n.Addr.Unmap().WithZone("") == want {
			return n, true, nil
		}
	}
	return Neighbour{}, false, nil
}

// indexOf is the index of the interface that has the local address, or of the
// zone of a link-local destination; 0 if neither says.
func indexOf(local, dst netip.Addr) int {
	if z := dst.Zone(); z != "" {
		if ifc, err := net.InterfaceByName(z); err == nil {
			return ifc.Index
		}
	}
	list, err := net.Interfaces()
	if err != nil {
		return 0
	}
	local = local.WithZone("")
	for _, ifc := range list {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if b, ok := netip.AddrFromSlice(n.IP); ok && b.Unmap() == local {
					return ifc.Index
				}
			}
		}
	}
	return 0
}
