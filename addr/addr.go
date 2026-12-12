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

// FlagNoDAD (0x02, IFA_F_NODAD) in [Addr.Flags] marks an IPv6 address that
// was usable at once, without duplicate address detection first; [NoDAD]
// sets it.
const FlagNoDAD = 0x02

// Addr is an address on an interface, as [List] reports it. On systems other
// than Linux only Index, Interface and Prefix are filled in.
type Addr struct {
	// Index is the interface's index, and Interface its name (empty if the
	// interface went away while the list was being read).
	Index     int
	Interface string

	// Prefix is the address and its network's length: 192.0.2.10/24. It has
	// no zone; a link-local IPv6 address's interface is Interface.
	Prefix netip.Prefix

	// Label is, on Linux, an IPv4 address's label: the interface's name, or
	// that and a suffix (eth0:vip). It is "" for IPv6.
	Label string

	// Proto is, on Linux 6.1 and later, who added the address (IFA_PROTO; see
	// [Proto]), valid when HasProto is true. Older kernels do not report it.
	Proto    uint8
	HasProto bool

	// Flags are, on Linux, the address's IFA_F_* flags: 0x01 secondary,
	// [FlagNoDAD] 0x02, 0x20 deprecated, 0x40 tentative (duplicate address
	// detection not done yet), 0x80 permanent (not from autoconfiguration),
	// and others in linux/if_addr.h.
	Flags uint32

	// Lifetime is, on Linux, the valid lifetime left, in whole seconds: the
	// kernel removes the address when it reaches zero. 0 means the address is
	// kept forever (and always on other systems).
	Lifetime time.Duration
}

// Option is something an added address may carry, for [AddAsRoot],
// [PutAsRoot], [PutAllAsRoot] and (On only) [DeleteAsRoot]. Every one is
// optional. When one is given twice the last wins, except NoDAD, which only
// adds a flag; nil options are skipped.
type Option func(*settings)

type settings struct {
	on    string
	label string
	proto uint8
	flags uint32
}

// On puts the address on (or, for DeleteAsRoot, removes it from) the
// interface called name. Without it, the interface is chosen from the
// addresses there are: a link-local IPv6 address's zone (fe80::10%eth0) names
// it; else the interface that already has the address; else the one whose
// network holds it, the longest such network winning. If no interface is on
// its network (a VIP on a dummy interface, say), or two are with the same
// length, On is needed, and the error says so. A name that is no interface
// fails with an error that wraps net.InterfaceByName's.
func On(name string) Option { return func(s *settings) { s.on = name } }

// Label labels an IPv4 address, as "ip addr add ... label" does: "vip" on eth0
// is eth0:vip, and a label that starts with the interface's name is used as
// it is. The whole label is at most 15 bytes; the kernel refuses a longer one
// with syscall.ERANGE. Labels exist for IPv4 only; for
// IPv6 it is ignored.
func Label(label string) Option { return func(s *settings) { s.label = label } }

// Proto marks the address as added by protocol n (IFA_PROTO, Linux 6.1+), so
// a program can find its own in List ([Addr.Proto], [Addr.HasProto]). The
// kernel defines 0 (unspecified), 1 (kernel, loopback), 2 (kernel, from a
// router advertisement) and 3 (kernel, link-local); choose a number above
// those for a program. 0 adds no protocol. Older kernels ignore it.
func Proto(n uint8) Option { return func(s *settings) { s.proto = n } }

// NoDAD makes an IPv6 address usable at once, without duplicate address
// detection first (otherwise it is "tentative" for a second or two and
// cannot be bound). Use it for an address known to be unique, such as a VIP.
// It does nothing to an IPv4 address.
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
