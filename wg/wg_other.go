//go:build !linux

package wg

import (
	"errors"
	"fmt"
	"runtime"
)

var errUnsupported = fmt.Errorf("wg: WireGuard devices are supported on Linux only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

// AddAsRoot is supported on Linux only.
func AddAsRoot(string, Key, ...Option) error { return errUnsupported }

// SetPeerAsRoot is supported on Linux only.
func SetPeerAsRoot(string, Key, ...PeerOption) error { return errUnsupported }

// RemovePeerAsRoot is supported on Linux only.
func RemovePeerAsRoot(string, Key) error { return errUnsupported }

// ShowAsRoot is supported on Linux only.
func ShowAsRoot(string) (Device, error) { return Device{}, errUnsupported }

// DeleteAsRoot is supported on Linux only.
func DeleteAsRoot(string) error { return errUnsupported }
