package neigh

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/dmartsapp/go-net/netlink"
)

// This file decodes Linux's netlink neighbour messages (RTM_NEWNEIGH). It has
// no build tag, so its tests run everywhere.

const (
	ntfRouter = 0x80 // ndm_flags: the neighbour is a router
	ndaDst    = 1    // NDA_DST: the neighbour's address
	ndaLLAddr = 2    // NDA_LLADDR: its hardware address
	ndmsgLen  = 12   // struct ndmsg
)

// parseNdMsg decodes one neighbour message's data: a struct ndmsg (family,
// three bytes of padding, interface index, state, flags, type) and then its
// attributes. names maps interface indexes to names. ok is false for a message
// that holds no IPv4 or IPv6 neighbour; listed is false as well for an entry
// that is not a neighbour anyone would list (NOARP: loopback, multicast; the
// broadcast MAC) - Lookup still finds those.
func parseNdMsg(b []byte, order binary.ByteOrder, names map[int]string) (n Neighbour, ok, listed bool, err error) {
	if len(b) < ndmsgLen {
		return Neighbour{}, false, false, errors.New("neigh: a neighbour message shorter than its header")
	}
	family := b[0]
	n.Index = int(int32(order.Uint32(b[4:8]))) //nolint:gosec // G115: ndm_ifindex is a C int, read back as one
	n.State = State(order.Uint16(b[8:10]))
	n.Router = b[10]&ntfRouter != 0
	n.Interface = names[n.Index]
	var mac []byte
	for rest := b[ndmsgLen:]; len(rest) >= 4; {
		l := int(order.Uint16(rest[0:2]))
		if l < 4 || l > len(rest) {
			return Neighbour{}, false, false, errors.New("neigh: a neighbour attribute runs past its message")
		}
		switch order.Uint16(rest[2:4]) &^ netlink.Nested {
		case ndaDst:
			if a, ok := netip.AddrFromSlice(rest[4:l]); ok {
				n.Addr = a.Unmap()
			}
		case ndaLLAddr:
			mac = rest[4:l]
		}
		rest = rest[min((l+3)&^3, len(rest)):]
	}
	if (family != 2 && family != 10) || !n.Addr.IsValid() {
		return Neighbour{}, false, false, nil
	}
	n.MAC = hardware(mac)
	if n.Addr.Is6() && n.Addr.IsLinkLocalUnicast() && n.Interface != "" {
		n.Addr = n.Addr.WithZone(n.Interface)
	}
	listed = n.State&NoARP == 0 && !n.Addr.IsMulticast() && !isBroadcastMAC(mac)
	return n, true, listed, nil
}
