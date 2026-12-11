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

// Protocols.
const (
	TCP  = 6
	UDP  = 17
	SCTP = 132
)

// ProtoNumber is a protocol's number, from its name: tcp, udp or sctp, in any
// case.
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

// ProtoName is a protocol's name, or its number for another.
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

// Service is a virtual service: an address, a protocol and a port. Only Addr
// and Port are needed; the rest have defaults.
type Service struct {
	Addr      netip.Addr
	Protocol  uint16 // TCP, UDP or SCTP; 0 is TCP
	Port      uint16
	Scheduler string // rr, wrr, lc, wlc, sh, mh, ...; "" is the kernel's default (wlc)
	// Persistence sends a client's connections to the same destination while
	// they come less than this far apart (whole seconds); 0 does not.
	Persistence time.Duration
}

// Key is what identifies a service, as "tcp/192.0.2.10:80".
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

// Method is how a destination is reached.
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

// String is "route", "tunnel" or "masquerade".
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
// rest have defaults.
type Dest struct {
	Addr netip.Addr
	Port uint16 // 0 is the service's port
	// Weight is its share of new connections. 0 takes none: a destination
	// added at 0 waits (until its checks pass, say), and one updated to 0
	// drains - its existing connections go on. Give 1 or more to send it
	// traffic.
	Weight  uint32
	Forward Method // DirectRoute unless said
	Stats   Stats  // filled in by Dests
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

// Stats are what IPVS counted for a destination.
type Stats struct {
	Conns      uint64 // connections scheduled there
	Packets    uint64 // packets forwarded to it
	Bytes      uint64
	OutPackets uint64 // replies forwarded back: Masquerade only - the others never see them
	OutBytes   uint64
	Active     uint32 // connections established now
	Inactive   uint32 // the others it still tracks: closing, or not yet established
	Persistent uint32 // persistence templates pointing at it
}

// Daemon is one of IPVS's connection-synchronisation daemons, kernel threads in
// a network namespace: a master sends that namespace's connections by multicast
// on Interface (224.0.0.81, UDP port 8848, TTL 1), and a backup takes in those
// of SyncID into its own connection table - so a director that takes the VIPs
// over already knows where every connection in progress goes.
type Daemon struct {
	Master    bool
	Interface string
	SyncID    uint32
}

// Role is "master" or "backup".
func (d Daemon) Role() string {
	if d.Master {
		return "master"
	}
	return "backup"
}
