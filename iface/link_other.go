//go:build !linux

package iface

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
)

var errChanges = fmt.Errorf("iface: creating and changing interfaces is supported on Linux only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

// AddDummyAsRoot creates a dummy interface: one that takes addresses and drops
// what is sent through it, the usual home of a virtual IP that must be local
// but not on a wire. It applies [NoARP], [Down] and [Index]; the other options
// are ignored. It returns the interface as the kernel made it (its Index,
// MTU 1500, a random hardware address).
//
// name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). It fails with syscall.EEXIST if the name (or the Index) is taken.
// It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AddDummyAsRoot(name string, opts ...Option) (Link, error) { return Link{}, errChanges }

// AddWireGuardAsRoot creates a WireGuard interface, without keys or peers: the
// wg package configures it. It applies [NoARP], [Down] and [Index]; a
// WireGuard interface has no hardware address, and MTU 1420.
//
// It needs the wireguard kernel module (in Linux since 5.6; the kernel loads
// it on demand), and fails with syscall.EOPNOTSUPP without it. name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). It
// fails with syscall.EEXIST if the name is taken. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AddWireGuardAsRoot(name string, opts ...Option) (Link, error) { return Link{}, errChanges }

// AddIPIPExternalAsRoot creates an IP-in-IP tunnel in collect-metadata
// ("external") mode: it takes IP-in-IP packets (IP protocol 4) from any sender
// and unwraps them, which is what an IPVS backend behind tunnel forwarding
// needs. A network namespace can have only one: a second fails with
// syscall.EEXIST. It applies [NoARP], [Down] and [Index]. It needs the ipip
// kernel module (loaded on demand). name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AddIPIPExternalAsRoot(name string, opts ...Option) (Link, error) { return Link{}, errChanges }

// AddIPIPAsRoot creates a point-to-point IP-in-IP tunnel to remote, an IPv4
// address: what is routed into the interface is wrapped in an IPv4 packet to
// remote. [LocalEnd] sets the outer source address and [TTL] the outer TTL;
// [NoARP], [Down] and [Index] apply too.
//
// It fails before anything is sent if remote, or the LocalEnd, is not an IPv4
// address (an IPv4-mapped IPv6 address counts as IPv4). It needs the ipip
// kernel module (loaded on demand). name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). It fails with syscall.EEXIST if
// the name is taken. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AddIPIPAsRoot(name string, remote netip.Addr, opts ...Option) (Link, error) {
	return Link{}, errChanges
}

// AddVethAsRoot creates a pair of virtual Ethernet interfaces: what one sends,
// the other receives, the usual way to join two network namespaces. The other
// end is named by [Peer], or is name with "p" added (veth0 and veth0p). [NoARP]
// and [Down] apply to both ends, [Index] to name only and [PeerIndex] to the
// peer only. Both ends come up unless Down is given.
//
// It returns name's Link; [ByName] finds the peer's. name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). The same goes for
// the peer's name. It fails with syscall.EEXIST if either name is taken. If
// the pair was created but the peer could not be brought up, the Link is
// returned together with that error. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AddVethAsRoot(name string, opts ...Option) (Link, error) { return Link{}, errChanges }

// SetMTUAsRoot sets the interface's MTU in bytes: the largest packet it sends,
// IP header included (1500 on Ethernet). The range depends on the interface's
// kind: a NIC's driver sets one, veth starts at 68, and a dummy takes any
// value; one outside it fails with syscall.EINVAL - and one below 0 or above
// 2147483647 does before anything is sent. Below 1280 the kernel turns IPv6
// off on the interface. An interface that does not exist fails before
// anything is sent, with an error that wraps net.InterfaceByName's. It needs
// root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func SetMTUAsRoot(name string, mtu int) error { return errChanges }

// SetHardwareAddrAsRoot sets the interface's hardware (MAC) address. mac must
// be as long as the interface's kind uses (6 bytes for Ethernet, veth and
// dummy); the kernel refuses another length (syscall.EINVAL), and a multicast
// address (low bit of the first byte set) with syscall.EADDRNOTAVAIL. Some
// drivers need the interface down first (syscall.EBUSY). An interface that does not exist fails before anything is sent, with an
// error that wraps net.InterfaceByName's. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func SetHardwareAddrAsRoot(name string, mac net.HardwareAddr) error { return errChanges }

// SetUpAsRoot brings the interface up (up true) or down, as "ip link set
// name up" does; nothing else about it changes. Bringing up a veth end whose
// peer is down works, but it carries nothing (no RUNNING flag) until the peer
// is up too. An interface that does not exist fails before anything is sent, with an
// error that wraps net.InterfaceByName's. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func SetUpAsRoot(name string, up bool) error { return errChanges }

// DeleteAsRoot removes the interface and every address and route on it; a veth
// pair goes with either end. Physical interfaces cannot be removed
// (syscall.EOPNOTSUPP). An interface that does not exist fails before anything is sent, with an
// error that wraps net.InterfaceByName's. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func DeleteAsRoot(name string) error { return errChanges }

// List returns every interface, in the system's order, as net.Interfaces sees them,
// with its kind ([Link.Kind], where the system says it) and its addresses
// ([Link.Addrs]). It needs no privilege.
func List() ([]Link, error) {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Link, 0, len(ifcs))
	for _, i := range ifcs {
		out = append(out, Link{Index: i.Index, Name: i.Name, Flags: i.Flags, MTU: i.MTU, HardwareAddr: i.HardwareAddr})
	}
	kinds(out)
	return withAddrs(out)
}

// ByName is the interface called name, as net.InterfaceByName finds it, with
// its kind and addresses; its error is net.InterfaceByName's for a name
// that is no interface. It needs no privilege.
func ByName(name string) (Link, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return Link{}, err
	}
	one := []Link{{Index: i.Index, Name: i.Name, Flags: i.Flags, MTU: i.MTU, HardwareAddr: i.HardwareAddr}}
	kinds(one)
	l, err := withAddrs(one)
	if err != nil {
		return Link{}, err
	}
	return l[0], nil
}
