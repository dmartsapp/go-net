// Package iface finds a network interface and picks, from its own addresses,
// the one to send to each destination from. That is how shint's --interface
// works.
//
// Binding the source address is the portable, unprivileged way to send from an
// interface (curl --interface does the same); binding a device by name needs
// privileges on some systems. An Interface's SourceFor method fits the Source
// field of go-net's ping, telnet and dns modules:
//
//	ifc, err := iface.Find("en0")
//	if err != nil {
//		return err
//	}
//	p := &ping.Pinger{Count: 4, Source: ifc.SourceFor}
//
// List and ByName return every interface with its kind (ethernet, wifi,
// loopback, bridge, veth, ...) where the system says it, and its addresses,
// as any user, everywhere.
//
// On Linux it also creates and changes interfaces: dummy interfaces, veth
// pairs, IP-in-IP tunnels (point-to-point, or one that takes tunnelled packets
// from any sender), an interface's MTU, hardware address and up/down state, and
// removes them. Those functions - and only those - end in AsRoot: they need
// root (CAP_NET_ADMIN). On other systems they return an error that wraps
// errors.ErrUnsupported.
//
//	vip0, err := iface.AddDummyAsRoot("vip0", iface.NoARP) // vip0.Index: the next free one
//	if err != nil {
//		return err
//	}
//	// IPVS's tunnel forwarding sends IP-in-IP to such an interface on the backends.
//	if _, err := iface.AddIPIPExternalAsRoot("tunl1"); err != nil {
//		return err
//	}
package iface

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode"
)

// Interface is a network interface and the addresses traffic may leave it
// from, as [Find] found them: a snapshot, not kept up to date. Call Find again
// to see addresses added or removed since.
type Interface struct {
	// Name is the interface's name as the system spells it, or the address
	// Find was given.
	Name string

	// Addrs are its IP addresses. A link-local IPv6 address carries the
	// interface as its zone.
	Addrs []netip.Addr
}

// Find finds the interface called name, in any case (en0, eth0, "Ethernet 2"),
// with its IP addresses, or the one that has name as one of its addresses
// (192.0.2.10, fe80::1); the Interface then holds just that address, and its
// Name is the address as given. On Solaris and illumos an interface includes
// its logical interfaces (net0:1, net0:2, ...), where those systems put some
// of its addresses. It needs no privilege.
//
// The errors: a [*NotFoundError] for a name that is no interface; an error
// for an empty name, an address this machine does not have, an interface
// with no IP address (often one that is down), or a system that cannot list
// its interfaces.
func Find(name string) (*Interface, error) {
	if name == "" {
		return nil, errors.New("iface: no interface named")
	}
	list, err := interfaces()
	if err != nil {
		return nil, fmt.Errorf("could not read the interface table: %w", err)
	}
	if a, err := netip.ParseAddr(name); err == nil {
		a = a.Unmap()
		for _, ifc := range list {
			for _, have := range interfaceAddrs(ifc) {
				if have.WithZone("") == a.WithZone("") {
					return &Interface{Name: name, Addrs: []netip.Addr{have}}, nil
				}
			}
		}
		return nil, fmt.Errorf("this machine has no address %s", a)
	}
	names := make([]string, 0, len(list))
	for _, ifc := range list {
		names = append(names, ifc.Name)
		if !strings.EqualFold(ifc.Name, name) {
			continue
		}
		addrs := interfaceAddrs(ifc)
		for _, logical := range list {
			if isLogicalOf(logical.Name, ifc.Name) {
				addrs = append(addrs, interfaceAddrs(logical)...)
			}
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("interface %s has no address to send from (is it up?)", ifc.Name)
		}
		return &Interface{Name: ifc.Name, Addrs: addrs}, nil
	}
	return nil, &NotFoundError{Name: name, Available: names}
}

// SourceFor picks the address to send to dst from: one of dst's family, the
// first such in Addrs. For an IPv6 destination it is a link-local address
// (fe80::/10) when dst is link-local, and otherwise one that is not, when
// there is one; failing that, any IPv6 address. An IPv4-mapped IPv6 dst counts
// as IPv4.
//
// Its signature fits the Source field of go-net's ping, telnet, udp, web and
// dns modules. It fails for a zero dst, or when the interface has no address
// of dst's family ("eth0 has no IPv6 address to send from"). It does not
// change i, so it is safe for concurrent use.
func (i *Interface) SourceFor(dst netip.Addr) (netip.Addr, error) {
	if !dst.IsValid() {
		return netip.Addr{}, errors.New("iface: no destination address")
	}
	dst = dst.Unmap()
	linkLocal := dst.Is6() && dst.IsLinkLocalUnicast()
	var fallback netip.Addr
	for _, a := range i.Addrs {
		a = a.Unmap()
		if a.Is4() != dst.Is4() {
			continue
		}
		if dst.Is4() || a.IsLinkLocalUnicast() == linkLocal {
			return a, nil
		}
		if !fallback.IsValid() {
			fallback = a
		}
	}
	if fallback.IsValid() {
		return fallback, nil
	}
	family := "IPv6"
	if dst.Is4() {
		family = "IPv4"
	}
	return netip.Addr{}, fmt.Errorf("%s has no %s address to send from", i.Name, family)
}

// NotFoundError is Find's error for a name that is no interface. The names
// there are help on systems whose names are long and easy to get wrong
// (Windows: "Ethernet 2", "Wi-Fi").
type NotFoundError struct {
	Name      string   // as given
	Available []string // the interfaces there are
}

// Error names the interface asked for and lists those there are, as in
// "no such interface eth9 (available: lo, eth0, wg0)". Characters that are not
// printable in the name are escaped, so a name typed with control characters
// cannot act on a terminal.
func (e *NotFoundError) Error() string {
	return fmt.Sprintf("no such interface %s (available: %s)", printable(e.Name), strings.Join(e.Available, ", "))
}

// printable escapes what is not printable, so a name typed with control
// characters cannot act on a terminal when the error is shown.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "\\x%02x", r)
		}
	}
	return b.String()
}

// interfaces and addrsOf read the system's interface table; tests replace them.
var (
	interfaces = net.Interfaces
	addrsOf    = func(ifc net.Interface) ([]net.Addr, error) { return ifc.Addrs() }
)

// interfaceAddrs are an interface's IP addresses, a link-local IPv6 one with the
// interface as its zone.
func interfaceAddrs(ifc net.Interface) []netip.Addr {
	raw, err := addrsOf(ifc)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, x := range raw {
		ipnet, ok := x.(*net.IPNet)
		if !ok {
			continue
		}
		a, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			continue
		}
		a = a.Unmap()
		if a.Is6() && a.IsLinkLocalUnicast() {
			a = a.WithZone(ifc.Name)
		}
		out = append(out, a)
	}
	return out
}

// isLogicalOf is whether name is one of physical's logical interfaces on Solaris
// and illumos: net0:1, net0:2, ... (Solaris 11.4 puts the machine's global IPv6
// address on net0:1.)
func isLogicalOf(name, physical string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(name), strings.ToLower(physical)+":")
	if !ok || rest == "" {
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
