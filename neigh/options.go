package neigh

import (
	"fmt"
	"net"
	"net/netip"
)

// Option overrides something the functions work out by themselves. Every one
// is optional; each function's documentation says which it reads, and the
// others are ignored. When one is given twice the last wins; nil options are
// skipped.
type Option func(*settings)

type settings struct {
	on  string
	mac net.HardwareAddr
	src netip.Addr
}

// On names the interface. Without it, the interface is: the one a link-local
// IPv6 address's zone names (fe80::1%eth0); else the one that has the address
// (for announcing an address of this machine); else the one the system would
// send to it through, found by connecting a UDP socket, which sends nothing.
// Loopback is never chosen. A name that is no interface fails with an error
// that wraps net.InterfaceByName's.
func On(name string) Option { return func(s *settings) { s.on = name } }

// MAC is the hardware address to announce ([AnnounceAsRoot]), or to probe
// from ([ProbeAsRoot], [ProbeAllAsRoot], whose answers from it are ignored as
// this machine's own); without it, the interface's own. Give one for an
// interface that has none (a tunnel), or to speak for another machine, as a
// failover pair does. It must be 6 bytes for Ethernet.
func MAC(mac net.HardwareAddr) Option { return func(s *settings) { s.mac = mac } }

// Source is where IPv6 probes come from ([ProbeAsRoot], [ProbeAllAsRoot]);
// without it, an IPv6 address of the interface: a global one, else its
// link-local one (a link-local one may still be tentative on an interface
// just brought up). It must be an address of this machine; the socket cannot
// bind another. IPv4 probes always come from 0.0.0.0, as RFC 5227 asks, and
// ignore it.
func Source(a netip.Addr) Option { return func(s *settings) { s.src = a } }

func options(opts []Option) settings {
	var s settings
	for _, o := range opts {
		if o != nil {
			o(&s)
		}
	}
	return s
}

// link is the interface for ip: the one named (On, or ip's zone), the one that
// has ip, or the one the system sends to ip through - found by connecting a
// UDP socket, which sends nothing and needs no privileges.
func link(ip netip.Addr, on string) (*net.Interface, error) {
	if !ip.IsValid() {
		return nil, errInvalid
	}
	ip = ip.Unmap()
	if on == "" {
		on = ip.Zone()
	}
	if on != "" {
		ifc, err := net.InterfaceByName(on)
		if err != nil {
			return nil, fmt.Errorf("neigh: %w", err)
		}
		return ifc, nil
	}
	index := indexOf(ip, netip.Addr{})
	if index == 0 {
		conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 9)))
		if err == nil {
			index = indexOf(conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), ip)
			_ = conn.Close()
		}
	}
	if index != 0 {
		if ifc, err := net.InterfaceByIndex(index); err == nil && ifc.Flags&net.FlagLoopback == 0 {
			return ifc, nil
		}
	}
	return nil, fmt.Errorf("neigh: no interface leads to %s: name one with neigh.On", ip)
}

// hardwareOf is the MAC to use on ifc: the one given, or its own.
func (s settings) hardwareOf(ifc *net.Interface) (net.HardwareAddr, error) {
	if len(s.mac) > 0 {
		return s.mac, nil
	}
	if len(ifc.HardwareAddr) == 0 {
		return nil, fmt.Errorf("neigh: %s has no hardware address: give one with neigh.MAC", ifc.Name)
	}
	return ifc.HardwareAddr, nil
}

// sourceOf is where IPv6 probes on ifc come from: the one given, or one of
// its IPv6 addresses - a global one first, as a link-local one may still be
// tentative on an interface just up.
func (s settings) sourceOf(ifc *net.Interface) (netip.Addr, error) {
	if s.src.IsValid() {
		return s.src.Unmap().WithZone(""), nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	var local netip.Addr
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok || ip.Is4() || ip.Is4In6() {
			continue
		}
		if !ip.IsLinkLocalUnicast() {
			return ip, nil
		}
		if !local.IsValid() {
			local = ip
		}
	}
	if local.IsValid() {
		return local, nil
	}
	return netip.Addr{}, fmt.Errorf("neigh: %s has no IPv6 address to probe from: give one with neigh.Source", ifc.Name)
}

// Lookup is the entry for ip, if the neighbour table has one - any entry,
// NOARP and failed ones included - on the interface [On] or ip's zone names,
// or on any interface (the first found). Any user may look, on every system
// [Table] supports. An IPv4-mapped ip counts as IPv4.
//
// ok is false when there is no such entry; the error is for an invalid ip, an
// interface name that is no interface, or a table that cannot be read.
func Lookup(ip netip.Addr, opts ...Option) (Neighbour, bool, error) {
	if !ip.IsValid() {
		return Neighbour{}, false, errInvalid
	}
	index := 0
	if on := options(opts).on; on != "" || ip.Zone() != "" {
		ifc, err := net.InterfaceByName(cmpOr(on, ip.Zone()))
		if err != nil {
			return Neighbour{}, false, fmt.Errorf("neigh: %w", err)
		}
		index = ifc.Index
	}
	all, err := entries()
	if err != nil {
		return Neighbour{}, false, err
	}
	n, ok := find(all, index, ip)
	return n, ok, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
