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

// Lookup is the entry for ip on the interface, if Table has one.
func Lookup(index int, ip netip.Addr) (Neighbour, bool, error) {
	table, err := Table()
	if err != nil {
		return Neighbour{}, false, err
	}
	n, ok := find(table, index, ip)
	return n, ok, nil
}

// PinAsRoot is supported on Linux only.
func PinAsRoot(int, netip.Addr, net.HardwareAddr) error { return errChanges }

// UnpinAsRoot is supported on Linux only.
func UnpinAsRoot(int, netip.Addr) error { return errChanges }

// AnnounceAsRoot is supported on Linux only.
func AnnounceAsRoot(int, net.HardwareAddr, netip.Addr) error { return errChanges }
