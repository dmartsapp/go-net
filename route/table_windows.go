//go:build windows

package route

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Table reads Windows's routing table, IPv4 and IPv6, with GetIpForwardTable2,
// which any user may call. Metric is the route's own metric; Windows adds the
// interface's metric when it compares routes, so Match may choose
// differently from Windows between routes on different interfaces. Multicast routes and the limited
// broadcast address (255.255.255.255) are left out.
func Table() ([]Route, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, fmt.Errorf("could not read the routing table: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table)) //nolint:gosec // G103: the table Windows gave, freed as its API asks
	names := map[uint32]string{}
	if list, err := net.Interfaces(); err == nil {
		for _, ifc := range list {
			names[uint32(ifc.Index)] = ifc.Name //nolint:gosec // G115: an index Windows gave, a ULONG
		}
	}
	var out []Route
	for _, row := range table.Rows() {
		dst, _, ok := winSockaddr(row.DestinationPrefix.Prefix.Family, *(*[24]byte)(unsafe.Pointer(&row.DestinationPrefix.Prefix.Data))) //nolint:gosec // G103: Data's 24 bytes, read as bytes
		if !ok || dst.IsMulticast() || dst == limitedBroadcast {
			continue
		}
		prefix, err := dst.Prefix(int(row.DestinationPrefix.PrefixLength))
		if err != nil {
			continue
		}
		r := Route{Prefix: prefix, Interface: names[row.InterfaceIndex], Metric: int(row.Metric), HasMetric: true}
		if gw, scope, ok := winSockaddr(row.NextHop.Family, *(*[24]byte)(unsafe.Pointer(&row.NextHop.Data))); ok && !gw.IsUnspecified() { //nolint:gosec // G103: Data's 24 bytes, read as bytes
			if scope != 0 && gw.IsLinkLocalUnicast() {
				gw = gw.WithZone(names[scope])
			}
			r.Gateway = gw
		}
		out = append(out, r)
	}
	return out, nil
}
