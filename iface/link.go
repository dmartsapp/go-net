package iface

import (
	"net"
	"net/netip"

	"github.com/dmartsapp/go-net/addr"
)

// This file: listing interfaces with their kind, and - on Linux, as root -
// creating, changing and removing them.

// Link is a network interface as [List] and [ByName] see it, and as the Add
// functions return it once made.
type Link struct {
	// Index is the kernel's number for the interface, from 1; it stays the same
	// until the interface is removed.
	Index int

	// Name is the interface's name, as the system spells it.
	Name string

	// Kind is what the system says the interface is, in the same words on
	// every system, or "" where the system does not say, or says something
	// not yet seen on a real machine of that system (iface does not guess):
	//
	//   - Linux: the driver of a virtual interface ("veth", "bridge", "tun",
	//     "ipip", "dummy", "wireguard", "vlan", ...); "loopback"; "ethernet"
	//     for an Ethernet interface with no virtual driver - "" instead on a
	//     machine with a Wi-Fi radio, where Wi-Fi and wired are not told
	//     apart yet.
	//   - macOS: "loopback", "ethernet" (built in, USB adapters, virtual machines'),
	//     "wifi", "thunderbolt", "bridge", "gif", "stf", "utun".
	//   - FreeBSD, NetBSD: "loopback", "ethernet". OpenBSD also "enc", "pflog".
	//   - Windows: "loopback", "ethernet".
	//   - Solaris, illumos and others: "loopback".
	Kind string

	// Flags are the interface's state as the net package names it: up,
	// broadcast, loopback, pointtopoint, multicast, running.
	Flags net.Flags

	// MTU is the largest packet the interface sends, in bytes, IP header included.
	MTU int

	// HardwareAddr is the interface's MAC address; nil for interfaces without
	// one (loopback on Linux, tunnels, WireGuard).
	HardwareAddr net.HardwareAddr

	// Addrs are the interface's IP addresses, each with its network's length
	// (192.0.2.10/24), as [addr.List] reports them: on Linux also each one's
	// label, flags and the lifetime left. Empty for an interface with no
	// address, as one that is down often is. On Solaris and illumos a logical
	// interface (net0:1) is a Link of its own, with its own addresses.
	Addrs []addr.Addr
}

// withAddrs fills in each link's Addrs from one [addr.List]. An address
// belongs to the link with its index, and - where the system names the
// interface an address is on - its name, so a logical interface's addresses
// stay its own.
func withAddrs(links []Link) ([]Link, error) {
	all, err := addr.List()
	if err != nil {
		return nil, err
	}
	// Several links share an index on Solaris and illumos (net0, net0:1).
	byIndex := make(map[int][]int, len(links))
	for i, l := range links {
		byIndex[l.Index] = append(byIndex[l.Index], i)
	}
	for _, a := range all {
		for _, i := range byIndex[a.Index] {
			if a.Interface == "" || a.Interface == links[i].Name {
				links[i].Addrs = append(links[i].Addrs, a)
			}
		}
	}
	return links, nil
}

// Option changes how the Add functions create an interface. Every one is
// optional: by default an interface is up, answers ARP, and has the next free
// index. Each Add function's documentation says which options it applies;
// the others are ignored. When an option is given twice, the last one wins.
type Option func(*create)

type create struct {
	noARP, down      bool
	index, peerIndex int
	peer             string
	local            netip.Addr
	ttl              uint8
}

var (
	// NoARP creates an interface that never answers ARP or neighbour discovery
	// (the NOARP flag): addresses on it are accepted, never announced. It is
	// what a virtual IP on a load balancer's backends needs, so that only the
	// load balancer answers for it.
	NoARP Option = func(c *create) { c.noARP = true }
	// Down leaves the interface down after it is created; [SetUpAsRoot] brings
	// it up later.
	Down Option = func(c *create) { c.down = true }
)

// Index creates the interface with index n (1 to 2147483647), failing with
// syscall.EEXIST if n is taken. Any other n but 0 makes the Add function fail
// before anything is sent; 0 is the default: the kernel gives the next free
// index, and the returned Link says which. For a veth pair it applies to the
// first end; see [PeerIndex].
func Index(n int) Option { return func(c *create) { c.index = n } }

// Peer names a veth pair's other end; by default it is the name with "p"
// added (veth0 and veth0p). The same naming rules apply as to the first end.
// Only [AddVethAsRoot] uses it.
func Peer(name string) Option { return func(c *create) { c.peer = name } }

// PeerIndex creates a veth pair's other end with index n, as [Index] does the
// first end. Only [AddVethAsRoot] uses it.
func PeerIndex(n int) Option { return func(c *create) { c.peerIndex = n } }

// LocalEnd sets a point-to-point tunnel's local end, the source address of
// its outer packets; it must be an address of this machine, and IPv4 for
// IP-in-IP. By default the kernel uses the address of the route to the far
// end. Only [AddIPIPAsRoot] uses it.
func LocalEnd(a netip.Addr) Option { return func(c *create) { c.local = a } }

// TTL sets the TTL of a tunnel's outer packets, 1 to 255; 0, the default,
// makes them inherit the inner packet's. Only [AddIPIPAsRoot] uses it.
func TTL(n uint8) Option { return func(c *create) { c.ttl = n } }
