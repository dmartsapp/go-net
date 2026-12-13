package speed

import "time"

// A UDP datagram's transit time - its send stamp against its arrival - is
// what jitter is made of, so both are read from a fine clock. Go's own
// monotonic clock is fine everywhere but Windows, where it moves with the
// clock interrupt (every 0.5 to 15.6 ms): there fineNow reads the
// performance counter (clock_windows.go).

// fineAt is the fine clock's reading at start, a moment in the recent past.
func fineAt(start time.Time) int64 { return fineNow() - int64(time.Since(start)) }
