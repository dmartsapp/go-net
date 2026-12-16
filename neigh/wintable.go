package neigh

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// This file decodes the neighbour table Windows returns from GetIpNetTable2.
// It has no build tag, so its tests run everywhere on bytes laid out by hand.
//
// MIB_IPNET_TABLE2 is a ULONG row count, padded to 8 bytes, then the rows.
// MIB_IPNET_ROW2 (88 bytes): Address (SOCKADDR_INET, 28), InterfaceIndex (4),
// InterfaceLuid (8), PhysicalAddress (32), PhysicalAddressLength (4), State
// (4), Flags (1: bit 0 IsRouter, bit 1 IsUnreachable, then padding to 4), and
// ReachabilityTime (4). Little-endian throughout.
const (
	winHeader = 8
	winRow    = 88
)

// winStates gives the NL_NEIGHBOR_STATE values as States.
var winStates = map[uint32]State{
	0: Failed, 1: Incomplete, 2: Probing, 3: Delay, 4: Stale, 5: Reachable, 6: Permanent,
}

// parseWinTable decodes the table. Multicast and broadcast entries, which
// Windows lists as permanent neighbours, are left out. A row count the bytes
// cannot hold is an error rather than a read past the end.
func parseWinTable(b []byte, names map[int]string) ([]Neighbour, error) {
	if len(b) < winHeader {
		return nil, fmt.Errorf("neigh: the neighbour table is %d bytes, shorter than its header", len(b))
	}
	count := uint64(binary.LittleEndian.Uint32(b))
	if count*winRow > uint64(len(b)-winHeader) { //nolint:gosec // G115: not negative: len(b) is at least winHeader
		return nil, fmt.Errorf("neigh: the neighbour table says it has %d rows, but holds %d bytes", count, len(b)-winHeader)
	}
	var out []Neighbour
	for i := range int(count) { //nolint:gosec // G115: count rows fit in len(b), checked above
		r := b[winHeader+i*winRow : winHeader+(i+1)*winRow]
		addr, ok := winSockaddr(binary.LittleEndian.Uint16(r[0:2]), [24]byte(r[4:28]))
		if !ok {
			continue
		}
		mac := r[40 : 40+min(int(binary.LittleEndian.Uint32(r[72:76])), 32)]
		if addr.IsMulticast() || addr == limitedBroadcast || isBroadcastMAC(mac) {
			continue
		}
		index := int(binary.LittleEndian.Uint32(r[28:32]))
		iface := names[index]
		if addr.Is6() && addr.IsLinkLocalUnicast() && iface != "" {
			addr = addr.WithZone(iface)
		}
		out = append(out, Neighbour{Addr: addr, MAC: hardware(mac), Index: index, Interface: iface,
			State: winStates[binary.LittleEndian.Uint32(r[76:80])], Router: r[80]&1 != 0})
	}
	return out, nil
}

// winSockaddr is the address in a Windows SOCKADDR_INET, given its family and
// the 24 bytes after the family and port: for AF_INET (2) the first 4 bytes;
// for AF_INET6 (23) the flow information, then the 16-byte address.
func winSockaddr(family uint16, data [24]byte) (netip.Addr, bool) {
	switch family {
	case 2:
		return netip.AddrFrom4([4]byte(data[0:4])), true
	case 23:
		return netip.AddrFrom16([16]byte(data[4:20])), true
	}
	return netip.Addr{}, false
}
