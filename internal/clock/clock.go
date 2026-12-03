// Package clock is a monotonic clock fine enough for round-trip times on every
// system: Now's values only mean something subtracted from each other.
package clock

import "time"

var epoch = time.Now()

// Since is the time from start, a value of Now, to now.
func Since(start time.Duration) time.Duration { return max(Now()-start, 0) }
