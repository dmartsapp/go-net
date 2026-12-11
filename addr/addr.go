// Package addr lists the addresses of this machine's interfaces and, on Linux,
// adds and removes them - including leased addresses, which the kernel removes
// by itself once their lifetime passes unless they are put again first: an
// address a program holds for as long as it is alive, and no longer, even if
// it is killed.
//
// List works as any user, everywhere. The functions that change addresses - and
// only those - end in AsRoot: they need root (CAP_NET_ADMIN), and on other
// systems return an error that wraps errors.ErrUnsupported.
//
// Only the address is needed: the interface is the one that already has it,
// or else the one on its network; On names it when neither says (a VIP on a
// dummy interface, say).
//
//	vip := netip.MustParsePrefix("192.0.2.10/32")
//	for {
//		// Gone 10 s after the last renewal, if this program dies.
//		if err := addr.PutAsRoot(vip, 10*time.Second); err != nil {
//			return err
//		}
//		time.Sleep(3 * time.Second)
//	}
package addr

import (
	"cmp"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// FlagNoDAD is IFA_F_NODAD, in Addr.Flags: an IPv6 address usable at once,
// without duplicate address detection first.
const FlagNoDAD = 0x02

// Addr is an address on an interface.
type Addr struct {
	Index     int          // the interface's index
	Interface string       // and its name
	Prefix    netip.Prefix // the address and its network's length
	Label     string       // Linux: an IPv4 address's label (eth0:vip)
	Proto     uint8        // Linux: who added it (IFA_PROTO), when HasProto
	HasProto  bool         // the kernel reported a protocol: it has the field (Linux 6.1+)
	Flags     uint32       // Linux: IFA_F_* flags
	Lifetime  time.Duration
	// Lifetime is the valid lifetime left: 0 for an address kept forever.
}

// Option is something an added address may carry. Every one is optional.
type Option func(*settings)

type settings struct {
	on    string
	label string
	proto uint8
	flags uint32
}

// On puts the address on the interface called name. Without it, the address
// goes on the interface that already has it, or else the one with an address
// on its network; a link-local IPv6 address's zone (fe80::10%eth0) says too.
func On(name string) Option { return func(s *settings) { s.on = name } }

// Label labels an IPv4 address (as ip addr add ... label does): "vip" on eth0
// is eth0:vip. Ignored for IPv6.
func Label(label string) Option { return func(s *settings) { s.label = label } }

// Proto marks the address as added by this program (IFA_PROTO, Linux 6.1+),
// so it can find its own in List.
func Proto(n uint8) Option { return func(s *settings) { s.proto = n } }

// NoDAD makes an IPv6 address usable at once, without duplicate address
// detection first.
var NoDAD Option = func(s *settings) { s.flags |= FlagNoDAD }

func options(opts []Option) settings {
	var s settings
	for _, o := range opts {
		if o != nil {
			o(&s)
		}
	}
	return s
}

// label is the label for an address on the interface called ifname.
func (s settings) labelOn(ifname string) string {
	if s.label == "" || strings.HasPrefix(s.label, ifname) {
		return s.label
	}
	return ifname + ":" + s.label
}

// pick is the interface an address goes on, from the addresses there are: the
// one named, the one that has it, or the one with the longest network that
// holds it - which must be one interface.
func pick(list []Addr, a netip.Addr, on string, byName func(string) (int, error)) (int, error) {
	a = a.Unmap()
	if on == "" {
		on = a.Zone()
	}
	if on != "" {
		return byName(on)
	}
	a = a.WithZone("")
	for _, x := range list {
		if x.Prefix.Addr().WithZone("") == a {
			return x.Index, nil
		}
	}
	best, bits, tie := 0, -1, false
	for _, x := range list {
		p := x.Prefix
		if p.Bits() >= p.Addr().BitLen() || !p.Masked().Contains(a) {
			continue
		}
		switch {
		case p.Bits() > bits:
			best, bits, tie = x.Index, p.Bits(), false
		case p.Bits() == bits && x.Index != best:
			tie = true
		}
	}
	switch {
	case best == 0:
		return 0, fmt.Errorf("addr: no interface is on %s's network: name one with addr.On", a)
	case tie:
		return 0, fmt.Errorf("addr: more than one interface is on %s's network: name one with addr.On", a)
	}
	return best, nil
}

// held is where the address is: its interface and length, the interface named
// when on is not "".
func held(list []Addr, a netip.Addr, on string) (Addr, error) {
	a = a.Unmap()
	if on == "" {
		on = a.Zone()
	}
	a = a.WithZone("")
	var found []Addr
	for _, x := range list {
		if x.Prefix.Addr().WithZone("") == a && (on == "" || x.Interface == on) {
			found = append(found, x)
		}
	}
	switch len(found) {
	case 0:
		return Addr{}, fmt.Errorf("addr: %s is not on %s: %w", a, cmp.Or(on, "any interface"), errNotHere)
	case 1:
		return found[0], nil
	}
	return Addr{}, fmt.Errorf("addr: %s is on more than one interface: name one with addr.On", a)
}
