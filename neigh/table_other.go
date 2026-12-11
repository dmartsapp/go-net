//go:build !linux && !windows && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package neigh

import (
	"errors"
	"fmt"
	"runtime"
)

// Table returns an error here: neigh reads the neighbour tables of Linux,
// macOS, the BSDs and Windows so far.
func Table() ([]Neighbour, error) {
	return nil, fmt.Errorf("neigh: reading the neighbour table is not supported on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
