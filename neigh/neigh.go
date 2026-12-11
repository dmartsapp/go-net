// Package neigh reads this machine's neighbour table - ARP for IPv4, NDP for
// IPv6 - on Linux, macOS, the BSDs and Windows, as any user, and on Linux
// changes it and talks to the link directly:
//
//   - Table lists every entry; Lookup finds one (any user, every system).
//   - Resolve has the system resolve an address - ARP or neighbour discovery -
//     and returns the entry it learned (any user, every system).
//   - PinAsRoot makes an entry permanent; UnpinAsRoot removes it.
//   - AnnounceAsRoot tells the link that an address is at a hardware address:
//     gratuitous ARP for IPv4, an unsolicited Neighbor Advertisement for IPv6.
//   - ProbeAsRoot and ProbeAllAsRoot ask the link who has an address - RFC 5227
//     ARP probes for IPv4, Neighbor Solicitations for IPv6 - and say who
//     answered, without the system's table getting in the way.
//
// The functions that end in AsRoot - and only those - need root
// (CAP_NET_ADMIN, CAP_NET_RAW), and on other systems return an error that wraps
// errors.ErrUnsupported.
//
//	table, err := neigh.Table()
//	if err != nil {
//		return err
//	}
//	for _, n := range table {
//		fmt.Println(n.Addr, n.MAC, n.Interface, n.State)
//	}
//
//	// Before taking 192.0.2.10: does anyone have it? (The interface, its
//	// MAC and the source are worked out; On, MAC and Source override them.)
//	mac, taken, err := neigh.ProbeAsRoot(netip.MustParseAddr("192.0.2.10"), time.Second)
package neigh

import (
	"net"
	"net/netip"
	"strings"
)

// State is what the system says about a neighbour: Linux's NUD_* bits, which
// Windows's states are given as too. macOS and the BSDs do not say, and leave
// it 0.
type State uint16

// The states.
const (
	Incomplete State = 0x01 // being resolved
	Reachable  State = 0x02 // confirmed recently
	Stale      State = 0x04 // not confirmed recently; checked on next use
	Delay      State = 0x08 // waiting a moment before probing
	Probing    State = 0x10 // being probed
	Failed     State = 0x20 // resolving failed (Windows: unreachable)
	NoARP      State = 0x40 // needs no resolving (loopback, point-to-point)
	Permanent  State = 0x80 // set by hand; never changes on its own
)

var stateNames = []struct {
	s    State
	name string
}{
	{Incomplete, "INCOMPLETE"}, {Reachable, "REACHABLE"}, {Stale, "STALE"}, {Delay, "DELAY"},
	{Probing, "PROBE"}, {Failed, "FAILED"}, {NoARP, "NOARP"}, {Permanent, "PERMANENT"},
}

// String names the state's bits, as ip neigh does - "REACHABLE", or
// "STALE|PERMANENT" for more than one - or "" for none.
func (s State) String() string {
	var parts []string
	for _, n := range stateNames {
		if s&n.s != 0 {
			parts = append(parts, n.name)
		}
	}
	return strings.Join(parts, "|")
}

// Usable is whether the entry has a hardware address traffic can be sent to:
// it is neither failed nor still being resolved.
func (s State) Usable() bool { return s&(Failed|Incomplete) == 0 }

// Neighbour is one entry of the neighbour table.
type Neighbour struct {
	Addr      netip.Addr       // a link-local IPv6 address carries its interface as zone
	MAC       net.HardwareAddr // nil while unresolved, or when resolving failed
	Index     int              // the interface's index
	Interface string           // and its name
	State     State
	Router    bool // an IPv6 neighbour that announced itself as a router
}

// hardware is b as a hardware address, or nil for none: empty, or all zeros
// (an entry still resolving, or one that failed).
func hardware(b []byte) net.HardwareAddr {
	for _, x := range b {
		if x != 0 {
			return net.HardwareAddr(append([]byte(nil), b...))
		}
	}
	return nil
}

// isBroadcastMAC is ff:ff:ff:ff:ff:ff, which a table may hold for a network's
// broadcast address - not a neighbour.
func isBroadcastMAC(b []byte) bool {
	if len(b) != 6 {
		return false
	}
	for _, x := range b {
		if x != 0xff {
			return false
		}
	}
	return true
}

// limitedBroadcast is listed as a neighbour by Windows; it is not one.
var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// find is the entry for ip on the interface among table.
// find is ip's entry on the interface with index, or on any when index is 0.
func find(table []Neighbour, index int, ip netip.Addr) (Neighbour, bool) {
	ip = ip.Unmap().WithZone("")
	for _, n := range table {
		if (index == 0 || n.Index == index) && n.Addr.Unmap().WithZone("") == ip {
			return n, true
		}
	}
	return Neighbour{}, false
}
