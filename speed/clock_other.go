//go:build !windows

package speed

import "time"

var clockBase = time.Now()

// fineNow reads the fine clock, in nanoseconds from an arbitrary start.
func fineNow() int64 { return int64(time.Since(clockBase)) }
