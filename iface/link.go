package iface

import (
	"net"
	"net/netip"
)

// This file: listing interfaces with their kind, and - on Linux, as root -
// creating, changing and removing them.

// Link is a network interface.
type Link struct {
	Index        int
	Name         string
	Kind         string // Linux: dummy, ipip, veth, bridge, ...; "" for a physical one, and elsewhere
	Flags        net.Flags
	MTU          int
	HardwareAddr net.HardwareAddr
}

// Option changes how an interface is created. Every one is optional: by
// default an interface is up, answers ARP, and has the next free index.
type Option func(*create)

type create struct {
	noARP, down      bool
	index, peerIndex int
	peer             string
	local            netip.Addr
	ttl              uint8
}

var (
	// NoARP creates an interface that never answers ARP or neighbour
	// discovery: addresses on it are accepted, never announced.
	NoARP Option = func(c *create) { c.noARP = true }
	// Down leaves the interface down.
	Down Option = func(c *create) { c.down = true }
)

// Index creates the interface with index n, failing (syscall.EEXIST) if n is
// taken. Without it the kernel gives the next free index; the returned Link
// says which.
func Index(n int) Option { return func(c *create) { c.index = n } }

// Peer names a veth pair's other end; by default it is the name with "p"
// added (veth0 and veth0p). Ignored for every other kind.
func Peer(name string) Option { return func(c *create) { c.peer = name } }

// PeerIndex creates a veth pair's other end with index n, as Index does the
// interface itself. Ignored for every other kind.
func PeerIndex(n int) Option { return func(c *create) { c.peerIndex = n } }

// LocalEnd sets a point-to-point tunnel's local end; by default the kernel
// uses the address of the way to the far end. Ignored for every other kind.
func LocalEnd(a netip.Addr) Option { return func(c *create) { c.local = a } }

// TTL sets the TTL of a tunnel's outer packets; by default they inherit the
// inner packet's. Ignored for every other kind.
func TTL(n uint8) Option { return func(c *create) { c.ttl = n } }
