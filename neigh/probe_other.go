//go:build !linux

package neigh

import (
	"net"
	"net/netip"
	"time"
)

func probeARP(int, net.HardwareAddr, []netip.Addr, map[netip.Addr]net.HardwareAddr) (func(time.Time, time.Duration) error, error) {
	return nil, errChanges
}

func probeNS(int, net.HardwareAddr, netip.Addr, []netip.Addr, map[netip.Addr]net.HardwareAddr) (func(time.Time, time.Duration) error, error) {
	return nil, errChanges
}

func unsupported() error { return errChanges }
