//go:build !windows

package clock

import "time"

// Now reads the clock.
func Now() time.Duration { return time.Since(epoch) }
