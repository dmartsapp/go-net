//go:build linux

package neigh

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/dmartsapp/go-net/netlink"
)

func dump() ([]netlink.Message, error) {
	return netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_GETNEIGH, Flags: netlink.FlagDump, Body: make([]byte, ndmsgLen)})
}

// Table returns the neighbour table, IPv4 and IPv6, in the kernel's order
// (one netlink dump, which any user may ask for), of the calling thread's
// network namespace. Entries that are not neighbours - NOARP ones such as
// loopback and multicast, and broadcast - are left out; [Lookup] still finds
// them.
func Table() ([]Neighbour, error) {
	msgs, err := dump()
	if err != nil {
		return nil, fmt.Errorf("neigh: reading the neighbour table: %w", err)
	}
	ns := names()
	var out []Neighbour
	for _, m := range msgs {
		if m.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		n, _, listed, err := parseNdMsg(m.Data, netlink.Native, ns)
		if err != nil {
			return nil, err
		}
		if listed {
			out = append(out, n)
		}
	}
	return out, nil
}

// entries is every entry, NOARP ones included.
func entries() ([]Neighbour, error) {
	msgs, err := dump()
	if err != nil {
		return nil, fmt.Errorf("neigh: reading the neighbour table: %w", err)
	}
	ns := names()
	var all []Neighbour
	for _, m := range msgs {
		if m.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		if n, ok, _, err := parseNdMsg(m.Data, netlink.Native, ns); err == nil && ok {
			all = append(all, n)
		}
	}
	return all, nil
}

func ndmsg(index int, ip netip.Addr, state State) []byte {
	b := make([]byte, ndmsgLen)
	b[0] = syscall.AF_INET6
	if ip.Is4() {
		b[0] = syscall.AF_INET
	}
	netlink.Native.PutUint32(b[4:8], uint32(int32(index))) //nolint:gosec // G115: an index the kernel gave: 1 to MaxInt32
	netlink.Native.PutUint16(b[8:10], uint16(state))
	return b
}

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
func PinAsRoot(ip netip.Addr, mac net.HardwareAddr, opts ...Option) error {
	ifc, err := link(ip, options(opts).on)
	if err != nil {
		return err
	}
	ip = ip.Unmap().WithZone("")
	b := ndmsg(ifc.Index, ip, Permanent)
	b = netlink.AppendAttr(b, ndaDst, ip.AsSlice())
	b = netlink.AppendAttr(b, ndaLLAddr, mac)
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWNEIGH, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagReplace, Body: b})
	return err
}

// UnpinAsRoot removes ip's entry, permanent or learned, on the interface [On]
// names or wherever [Lookup] finds it; the kernel learns it again as it needs
// it. It returns syscall.ENOENT, before sending anything, if there is none.
// It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func UnpinAsRoot(ip netip.Addr, opts ...Option) error {
	n, ok, err := Lookup(ip, opts...)
	if err != nil {
		return err
	}
	if !ok {
		return syscall.ENOENT
	}
	ip = ip.Unmap().WithZone("")
	b := netlink.AppendAttr(ndmsg(n.Index, ip, 0), ndaDst, ip.AsSlice())
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_DELNEIGH, Flags: netlink.FlagAck, Body: b})
	return err
}
