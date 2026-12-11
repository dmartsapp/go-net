//go:build !linux

package iface

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
)

var errChanges = fmt.Errorf("iface: creating and changing interfaces is supported on Linux only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

// AddDummyAsRoot is supported on Linux only.
func AddDummyAsRoot(string, ...Option) (Link, error) { return Link{}, errChanges }

// AddWireGuardAsRoot is supported on Linux only.
func AddWireGuardAsRoot(string, ...Option) (Link, error) { return Link{}, errChanges }

// AddIPIPExternalAsRoot is supported on Linux only.
func AddIPIPExternalAsRoot(string, ...Option) (Link, error) { return Link{}, errChanges }

// AddIPIPAsRoot is supported on Linux only.
func AddIPIPAsRoot(string, netip.Addr, ...Option) (Link, error) { return Link{}, errChanges }

// AddVethAsRoot is supported on Linux only.
func AddVethAsRoot(string, ...Option) (Link, error) { return Link{}, errChanges }

// SetMTUAsRoot is supported on Linux only.
func SetMTUAsRoot(string, int) error { return errChanges }

// SetHardwareAddrAsRoot is supported on Linux only.
func SetHardwareAddrAsRoot(string, net.HardwareAddr) error { return errChanges }

// SetUpAsRoot is supported on Linux only.
func SetUpAsRoot(string, bool) error { return errChanges }

// DeleteAsRoot is supported on Linux only.
func DeleteAsRoot(string) error { return errChanges }

// List returns every interface, as the standard library sees them (no kind).
func List() ([]Link, error) {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Link, 0, len(ifcs))
	for _, i := range ifcs {
		out = append(out, Link{Index: i.Index, Name: i.Name, Flags: i.Flags, MTU: i.MTU, HardwareAddr: i.HardwareAddr})
	}
	return out, nil
}

// ByName is the interface called name.
func ByName(name string) (Link, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return Link{}, err
	}
	return Link{Index: i.Index, Name: i.Name, Flags: i.Flags, MTU: i.MTU, HardwareAddr: i.HardwareAddr}, nil
}
