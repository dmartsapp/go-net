//go:build !linux

package ipvs

import (
	"errors"
	"fmt"
	"runtime"
)

var errUnsupported = fmt.Errorf("ipvs: IPVS is in the Linux kernel only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

// Conn is IPVS in this network namespace.
type Conn struct{}

// OpenAsRoot is supported on Linux only.
func OpenAsRoot() (*Conn, error) { return nil, errUnsupported }

// AddService is supported on Linux only.
func (*Conn) AddService(Service) error { return errUnsupported }

// UpdateService is supported on Linux only.
func (*Conn) UpdateService(Service) error { return errUnsupported }

// DelService is supported on Linux only.
func (*Conn) DelService(Service) error { return errUnsupported }

// AddDest is supported on Linux only.
func (*Conn) AddDest(Service, Dest) error { return errUnsupported }

// UpdateDest is supported on Linux only.
func (*Conn) UpdateDest(Service, Dest) error { return errUnsupported }

// DelDest is supported on Linux only.
func (*Conn) DelDest(Service, Dest) error { return errUnsupported }

// Services is supported on Linux only.
func (*Conn) Services() ([]Service, error) { return nil, errUnsupported }

// Dests is supported on Linux only.
func (*Conn) Dests(Service) ([]Dest, error) { return nil, errUnsupported }

// Flush is supported on Linux only.
func (*Conn) Flush() error { return errUnsupported }

// AddDaemon is supported on Linux only.
func (*Conn) AddDaemon(Daemon) error { return errUnsupported }

// DelDaemon is supported on Linux only.
func (*Conn) DelDaemon(bool) error { return errUnsupported }

// Daemons is supported on Linux only.
func (*Conn) Daemons() ([]Daemon, error) { return nil, errUnsupported }
