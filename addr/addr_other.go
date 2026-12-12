//go:build !linux

package addr

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"time"
)

var errChanges = fmt.Errorf("addr: adding and removing addresses is supported on Linux only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

var errNotHere = errChanges

// AddAsRoot adds the address p.Addr() with network length p.Bits() (so
// 192.0.2.10/24 also gives the kernel's route to 192.0.2.0/24; use /32 or
// /128 for an address alone), kept until removed. It fails with
// syscall.EEXIST if the interface has the address already. [On], [Label],
// [Proto] and [NoDAD] are optional. The interface is chosen as [On] describes; when none can be, the error says
// so before anything is sent.
//
// An invalid p fails before anything is sent. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AddAsRoot(p netip.Prefix, opts ...Option) error { return errChanges }

// PutAsRoot adds an address, or replaces the one there, with a lifetime: the
// kernel removes it by itself once lifetime has passed, unless PutAsRoot is
// called again first - a lease, renewed. Renew well inside the lifetime (every
// third of it, say), so one late renewal does not drop the address.
//
// lifetime is counted in whole seconds, rounded down: at least 1 second (a
// shorter one fails before anything is sent), at most 4294967294 seconds
// (about 136 years). Both the valid and the preferred lifetime are set to it.
// IPv4 addresses have had lifetimes since Linux 3.9.
//
// Options and the choice of interface are as for [AddAsRoot]. The kernel
// tells addresses apart by address and network length, so putting
// 192.0.2.10/28 where 192.0.2.10/32 is adds a second address beside it. It
// needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func PutAsRoot(p netip.Prefix, lifetime time.Duration, opts ...Option) error { return errChanges }

// PutAllAsRoot puts many addresses as [PutAsRoot] does, with the same lifetime
// and options, on one socket: 32 requests sent, then their answers read, and
// so on, so renewing thousands of leases every few seconds opens no socket for
// each. The addresses are listed once, at the start, to choose interfaces.
//
// The map holds the error of each address that failed, keyed by p.Addr() (an
// address given twice appears once); it is empty, never nil, when all
// worked. One address failing does not stop the others. The second result is
// an error that stopped the whole call: a lifetime under a second (nothing
// sent), the address listing failing, or the socket failing part way, after
// which the addresses not yet answered are missing from the map though their
// outcome is unknown. An empty ps does nothing. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func PutAllAsRoot(ps []netip.Prefix, lifetime time.Duration, opts ...Option) (map[netip.Addr]error, error) {
	return map[netip.Addr]error{}, errChanges
}

// DeleteAsRoot removes the address a, whatever its network length, from the
// interface that has it; [On] says which when more than one does, and a
// link-local address's zone does too. Only On applies; the other options are
// ignored.
//
// It fails with an error that wraps syscall.EADDRNOTAVAIL if no interface (or
// not the one named) has it, and with an error that says so if several have
// it and On is not given; both before anything is sent. An invalid a fails
// too. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func DeleteAsRoot(a netip.Addr, opts ...Option) error { return errChanges }

// List returns every address of every interface, as net.Interfaces sees
// them: only Index, Interface and Prefix are filled in on this system. It
// needs no privilege.
func List() ([]Addr, error) {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Addr
	for _, ifc := range ifcs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, x := range addrs {
			n, ok := x.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			bits, _ := n.Mask.Size()
			out = append(out, Addr{Index: ifc.Index, Interface: ifc.Name, Prefix: netip.PrefixFrom(ip.Unmap(), bits)})
		}
	}
	return out, nil
}
