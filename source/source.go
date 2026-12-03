// Package source picks the local address traffic leaves from: one of an
// interface's own addresses, chosen to suit each destination.
//
// Binding the source address is the portable, unprivileged way to send from an
// interface (curl --interface does the same); binding a device by name needs
// privileges on some systems. A Picker's For method fits the Source field of
// the other go-net packages:
//
//	from, err := source.Interface("en0")
//	if err != nil {
//		return err
//	}
//	p := &ping.Pinger{Count: 4, Source: from.For}
package source

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode"
)

// Picker chooses, for each destination, the address to send from.
type Picker struct {
	name  string
	addrs []netip.Addr
}

// Interface returns a Picker for name: an interface, by its name in any case
// (en0, eth0, "Ethernet 2"), or an address this machine has. On Solaris and
// illumos an interface includes its logical interfaces (net0:1, net0:2, ...),
// where those systems put some of its addresses.
func Interface(name string) (*Picker, error) {
	if name == "" {
		return nil, errors.New("source: no interface named")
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
					return &Picker{name: name, addrs: []netip.Addr{have}}, nil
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
		return &Picker{name: ifc.Name, addrs: addrs}, nil
	}
	return nil, &NoInterfaceError{Name: name, Available: names}
}

// Addrs returns a Picker that sends from the given addresses, which should be
// this machine's. It is for addresses found some other way; Interface checks
// them.
func Addrs(addrs ...netip.Addr) *Picker {
	p := &Picker{}
	for _, a := range addrs {
		if a.IsValid() {
			p.addrs = append(p.addrs, a.Unmap())
		}
	}
	if len(p.addrs) > 0 {
		p.name = p.addrs[0].String()
	}
	return p
}

// Name is the interface's name, as the system spells it, or the address the
// Picker was made from.
func (p *Picker) Name() string { return p.name }

// Addrs are the addresses traffic may leave from. A link-local IPv6 address
// carries its interface as its zone.
func (p *Picker) Addrs() []netip.Addr { return append([]netip.Addr(nil), p.addrs...) }

// For picks the address to send to dst from: one of dst's family. For an IPv6
// destination it is a link-local address when dst is link-local, and otherwise
// one that is not, when there is one.
func (p *Picker) For(dst netip.Addr) (netip.Addr, error) {
	if !dst.IsValid() {
		return netip.Addr{}, errors.New("source: no destination address")
	}
	dst = dst.Unmap()
	linkLocal := dst.Is6() && dst.IsLinkLocalUnicast()
	var fallback netip.Addr
	for _, a := range p.addrs {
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
	return netip.Addr{}, fmt.Errorf("%s has no %s address to send from", p.name, family)
}

// NoInterfaceError is Interface's error for a name that is no interface. The
// names that are help on systems whose names are long and easy to get wrong
// (Windows: "Ethernet 2", "Wi-Fi").
type NoInterfaceError struct {
	Name      string   // as given
	Available []string // the interfaces there are
}

func (e *NoInterfaceError) Error() string {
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
