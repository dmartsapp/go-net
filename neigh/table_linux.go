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

// Table returns the neighbour table, IPv4 and IPv6 (one netlink dump, which any
// user may ask for). Entries that are not neighbours - NOARP ones such as
// loopback and multicast, and broadcast - are left out.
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
	netlink.Native.PutUint32(b[4:8], uint32(int32(index)))
	netlink.Native.PutUint16(b[8:10], uint16(state))
	return b
}

// PinAsRoot makes ip's entry mac, permanently: nothing on the network can
// change it by answering ARP or neighbour discovery. It replaces an entry that
// is there. The interface is the one the system sends to ip through, unless
// On says.
// It needs root (CAP_NET_ADMIN).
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

// UnpinAsRoot removes ip's entry (syscall.ENOENT if there is none), on the
// interface On names or wherever it is; the kernel learns it again as it
// needs it.
// It needs root (CAP_NET_ADMIN).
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
