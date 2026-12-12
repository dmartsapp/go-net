//go:build !linux && !windows && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package route

import (
	"fmt"
	"runtime"
)

// Table returns an error on this system: route reads the routing tables of
// Linux, macOS, the BSDs and Windows so far.
func Table() ([]Route, error) {
	return nil, fmt.Errorf("route: reading the routing table is not supported on %s: it reads the routing tables of Linux, macOS, the BSDs and Windows", runtime.GOOS)
}
