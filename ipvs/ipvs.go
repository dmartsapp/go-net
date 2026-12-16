// Package ipvs programs Linux's in-kernel load balancer, IPVS, over its generic
// netlink interface - no ipvsadm: virtual services, their destinations
// (backends) with each one's counters, and the connection-synchronisation
// daemons that let a standby director take over connections in progress.
//
// IPVS answers root only - even to list - so everything goes through a Conn,
// and the only way to get one is OpenAsRoot: it needs root (CAP_NET_ADMIN) and
// the ip_vs kernel module. On other systems OpenAsRoot returns an error that
// wraps errors.ErrUnsupported.
//
//	c, err := ipvs.OpenAsRoot()
//	if err != nil {
//		return err
//	}
//	// TCP, the kernel's scheduler (wlc); Protocol and Scheduler say otherwise.
//	web := ipvs.Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 80}
//	if err := c.AddService(web); err != nil {
//		return err
//	}
//	// Port 80 (the service's), direct routing.
//	err = c.AddDest(web, ipvs.Dest{Addr: netip.MustParseAddr("10.0.0.21"), Weight: 1})
package ipvs

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Protocols, as IP protocol numbers, for [Service.Protocol].
const (
	TCP  = 6   // IPPROTO_TCP
	UDP  = 17  // IPPROTO_UDP
	SCTP = 132 // IPPROTO_SCTP; the kernel needs ip_vs built with SCTP support
)

// ProtoNumber is a protocol's number, from its name: tcp, udp or sctp, in any
// case. Another name is an error.
func ProtoNumber(name string) (uint16, error) {
	switch strings.ToLower(name) {
	case "tcp":
		return TCP, nil
	case "udp":
		return UDP, nil
	case "sctp":
		return SCTP, nil
	}
	return 0, fmt.Errorf("ipvs: %q is not tcp, udp or sctp", name)
}

// ProtoName is a protocol's name in lower case ("tcp", "udp", "sctp"), or its
// number as text ("47") for another.
func ProtoName(n uint16) string {
	switch n {
	case TCP:
		return "tcp"
	case UDP:
		return "udp"
	case SCTP:
		return "sctp"
	}
	return fmt.Sprint(n)
}

// Service is a virtual service: an address, a protocol and a port, which
// together identify it. Only Addr and Port are needed; the rest have
// defaults. The address need not be on this machine for IPVS to take its
// traffic, but the traffic must reach the director (usually the VIP is on a
// dummy interface, with go-net's addr module).
type Service struct {
	// Addr is the virtual IP, IPv4 or IPv6; an IPv4-mapped address counts as
	// IPv4.
	Addr netip.Addr

	// Protocol is TCP, UDP or SCTP; 0 is TCP.
	Protocol uint16

	// Port is the port clients connect to. 0 means every port (an "all
	// ports" service, meant for use with Persistence).
	Port uint16

	// Scheduler is how new connections are spread: rr (round robin), wrr
	// (weighted round robin), lc (least connections), wlc (weighted least
	// connections), sh (source hashing), mh (Maglev hashing), and others the
	// kernel has (ipvsadm(8) lists them). "" is wlc, the kernel's default.
	Scheduler string

	// Persistence sends a client's connections to the same destination while
	// they come less than this far apart: whole seconds, rounded down, so
	// anything under a second (or negative) is 0, which turns it off; more
	// than 4294967295 seconds is taken as that.
	Persistence time.Duration
}

// Key is what identifies a service, as "tcp/192.0.2.10:80" or
// "udp/[2001:db8::10]:53", with the defaults filled in (Protocol 0 is tcp).
// Two Services with the same Key are the same service to the kernel.
func (s Service) Key() string {
	s = s.norm()
	return fmt.Sprintf("%s/%s", ProtoName(s.Protocol), netip.AddrPortFrom(s.Addr, s.Port))
}

// norm is s with its defaults filled in.
func (s Service) norm() Service {
	if s.Protocol == 0 {
		s.Protocol = TCP
	}
	s.Addr = s.Addr.Unmap()
	return s
}

// Method is how a destination is reached, for [Dest.Forward]. The zero value
// is DirectRoute.
type Method uint8

const (
	// DirectRoute rewrites only the frame's destination MAC: the destination
	// is on a network the director is on, holds the VIP on a NOARP interface,
	// and answers clients itself.
	DirectRoute Method = iota
	// Tunnel wraps each packet in IP-in-IP to the destination, which unwraps
	// it (iface.AddIPIPExternalAsRoot), holds the VIP, and answers clients itself.
	Tunnel
	// Masquerade rewrites the destination address (NAT): replies must come
	// back through the director.
	Masquerade
)

// String is "route", "tunnel" or "masquerade", as ipvsadm names them, or
// "method(N)" for a value that is none of these.
func (m Method) String() string {
	switch m {
	case DirectRoute:
		return "route"
	case Tunnel:
		return "tunnel"
	case Masquerade:
		return "masquerade"
	}
	return fmt.Sprintf("method(%d)", uint8(m))
}

// Dest is a destination - a backend - of a service. Only Addr is needed; the
// rest have defaults. Addr and Port identify it within its service.
type Dest struct {
	// Addr is the destination's address. It must be of the service's family
	// unless Forward is Tunnel.
	Addr netip.Addr

	// Port is where Masquerade sends connections; 0 is the service's port.
	// DirectRoute and Tunnel do not rewrite ports, so their destinations
	// get the service's port whatever Port says (the kernel keeps the value
	// as an identifier).
	Port uint16

	// Weight is its share of new connections. 0 takes none: a destination
	// added at 0 waits (until its checks pass, say), and one updated to 0
	// drains - its existing connections go on. Give 1 or more to send it
	// traffic. Schedulers without weights (rr, lc) treat any weight above 0
	// alike.
	Weight uint32

	// Forward is how traffic reaches it: DirectRoute unless said.
	Forward Method

	// Stats are its counters, filled in by Conn.Dests and ignored elsewhere.
	Stats Stats
}

// norm is d with its defaults filled in, for service s. Weight has none: 0
// is a weight IPVS means (no new connections), so it is left as given.
func (d Dest) norm(s Service) Dest {
	if d.Port == 0 {
		d.Port = s.Port
	}
	d.Addr = d.Addr.Unmap()
	return d
}

// Stats are what IPVS counted for a destination since it was added. The
// counters only grow (Conns, Packets, Bytes, OutPackets, OutBytes); Active,
// Inactive and Persistent are counts at the moment of listing.
type Stats struct {
	Conns      uint64 // connections scheduled there
	Packets    uint64 // packets forwarded to it
	Bytes      uint64 // bytes of those packets, IP headers included
	OutPackets uint64 // replies forwarded back: Masquerade only - the others never see them
	OutBytes   uint64 // bytes of those replies
	Active     uint32 // connections established now
	Inactive   uint32 // the others it still tracks: closing, or not yet established
	Persistent uint32 // persistence templates pointing at it
}

// Daemon is one of IPVS's connection-synchronisation daemons, kernel threads in
// a network namespace: a master sends that namespace's connections by multicast
// on Interface (224.0.0.81, UDP port 8848, TTL 1), and a backup takes in those
// of SyncID into its own connection table - so a director that takes the VIPs
// over already knows where every connection in progress goes. The master and
// backup of a pair use the same SyncID; Interface must take multicast.
type Daemon struct {
	// Master is true for a master (sends), false for a backup (receives).
	Master bool

	// Interface is the name of the interface the daemon sends or receives
	// on; it must exist, be up, and take multicast.
	Interface string

	// SyncID tells pairs on one network apart: a backup takes in only the
	// connections its master sends with the same SyncID. 0 is a valid ID.
	SyncID uint32
}

// Role is "master" for a master daemon, "backup" for a backup.
func (d Daemon) Role() string {
	if d.Master {
		return "master"
	}
	return "backup"
}
