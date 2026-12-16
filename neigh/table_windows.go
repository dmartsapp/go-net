//go:build windows

package neigh

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// GetIpNetTable2 has no wrapper in golang.org/x/sys/windows; it is called
// from iphlpapi.dll, loaded from the system directory only.
var (
	iphlpapi       = windows.NewLazySystemDLL("iphlpapi.dll")
	getIPNetTable2 = iphlpapi.NewProc("GetIpNetTable2")
)

// Table reads Windows's neighbour table, IPv4 and IPv6, with GetIpNetTable2,
// which any user may call. Windows's states are given as the Linux bits
// [State] names (unreachable as Failed). Multicast and broadcast entries,
// which Windows lists as permanent neighbours, are left out.
func Table() ([]Neighbour, error) {
	if err := getIPNetTable2.Find(); err != nil {
		return nil, fmt.Errorf("neigh: reading the neighbour table: %w", err)
	}
	var table unsafe.Pointer
	if r, _, _ := getIPNetTable2.Call(uintptr(windows.AF_UNSPEC), uintptr(unsafe.Pointer(&table))); r != 0 { //nolint:gosec // G103: a pointer to a local, for the call to fill
		return nil, fmt.Errorf("neigh: reading the neighbour table: %w", windows.Errno(r))
	}
	defer windows.FreeMibTable(table)
	rows := *(*uint32)(table)
	return parseWinTable(unsafe.Slice((*byte)(table), winHeader+int(rows)*winRow), names()) //nolint:gosec // G103: the table Windows gave, as long as its header says
}
