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

// PinAsRoot is supported on Linux only.
func PinAsRoot(netip.Addr, net.HardwareAddr, ...Option) error { return errChanges }

// UnpinAsRoot is supported on Linux only.
func UnpinAsRoot(netip.Addr, ...Option) error { return errChanges }

// AnnounceAsRoot is supported on Linux only.
func AnnounceAsRoot(ip netip.Addr, _ ...Option) error {
	if !ip.IsValid() {
		return errInvalid
	}
	return errChanges
}
