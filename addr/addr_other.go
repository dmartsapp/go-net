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

// AddAsRoot is supported on Linux only.
func AddAsRoot(int, netip.Prefix, Options) error { return errChanges }

// PutAsRoot is supported on Linux only.
func PutAsRoot(int, netip.Prefix, Options, time.Duration) error { return errChanges }

// PutAllAsRoot is supported on Linux only.
func PutAllAsRoot([]Lease, time.Duration) (map[netip.Addr]error, error) {
	return map[netip.Addr]error{}, errChanges
}

// DeleteAsRoot is supported on Linux only.
func DeleteAsRoot(int, netip.Prefix) error { return errChanges }

// List returns every address of every interface, as the standard library sees
// them: index and prefix only.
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
			out = append(out, Addr{Index: ifc.Index, Prefix: netip.PrefixFrom(ip.Unmap(), bits)})
		}
	}
	return out, nil
}
