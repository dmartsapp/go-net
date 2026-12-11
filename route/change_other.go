//go:build !linux

package route

import (
	"errors"
	"fmt"
	"runtime"
)

var errChanges = fmt.Errorf("route: changing the routing table is supported on Linux only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

// AddAsRoot is supported on Linux only.
func AddAsRoot(Route) error { return errChanges }

// ReplaceAsRoot is supported on Linux only.
func ReplaceAsRoot(Route) error { return errChanges }

// DeleteAsRoot is supported on Linux only.
func DeleteAsRoot(Route) error { return errChanges }
