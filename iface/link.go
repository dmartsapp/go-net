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

// Option changes how an interface is created.
type Option int

const (
	// NoARP creates an interface that never answers ARP or neighbour
	// discovery: addresses on it are accepted, never announced.
	NoARP Option = 1 << iota
	// Down leaves the interface down; it is brought up otherwise.
	Down
)

// IPIP is a point-to-point IP-in-IP tunnel's ends.
type IPIP struct {
	Local  netip.Addr // this machine's end; may be left unset
	Remote netip.Addr // the far end
	TTL    uint8      // of the outer packets; 0 inherits the inner packet's
}
