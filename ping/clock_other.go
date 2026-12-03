//go:build !windows

package ping

import "time"

// ticks reads a monotonic clock, for round-trip times.
func ticks() time.Duration { return time.Since(epoch) }
