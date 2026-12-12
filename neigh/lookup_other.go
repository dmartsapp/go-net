//go:build !linux

package neigh

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
)

var errChanges = fmt.Errorf("neigh: changing the neighbour table and talking to the link are supported on Linux only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

func entries() ([]Neighbour, error) { return Table() }

// PinAsRoot makes ip's entry mac, permanently (the PERMANENT state, as
// "ip neigh replace ... nud permanent"): nothing on the network can change it
// by answering ARP or neighbour discovery, and it stays until removed or the
// interface goes. It replaces an entry that is there. Only [On] applies.
// The interface is chosen as [On] describes, and the choice fails (before
// anything is sent) when no interface but loopback leads to ip.
//
// mac should be as long as the interface's hardware addresses (6 bytes for
// Ethernet); the kernel refuses another length with syscall.EINVAL. It needs
// root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func PinAsRoot(ip netip.Addr, mac net.HardwareAddr, opts ...Option) error { return errChanges }

// UnpinAsRoot removes ip's entry, permanent or learned, on the interface [On]
// names or wherever [Lookup] finds it; the kernel learns it again as it needs
// it. It returns syscall.ENOENT, before sending anything, if there is none.
// It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func UnpinAsRoot(ip netip.Addr, opts ...Option) error { return errChanges }

// AnnounceAsRoot sends one round of announcements that ip is here, so the
// link's switches and hosts update their tables at once (after a failover,
// say): for IPv4 a gratuitous ARP request and then a gratuitous reply, for
// IPv6 an unsolicited Neighbor Advertisement with the override flag, to all
// nodes (ff02::1). Repeat it a few times, a second or so apart: switches and
// hosts miss single packets.
//
// It is sent on the interface that has ip (or [On]'s), as its MAC (or
// [MAC]'s). The interface is chosen as [On] describes, and the choice fails (before
// anything is sent) when no interface but loopback leads to ip. An interface without a hardware address needs MAC. ip
// need not be an address of this machine for IPv4; for IPv6 the advertisement
// is sent from ip, so it must be.
//
// It needs root (CAP_NET_RAW for the packet socket); without it the error
// wraps syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AnnounceAsRoot(ip netip.Addr, opts ...Option) error {
	if !ip.IsValid() {
		return errInvalid
	}
	return errChanges
}
