package speed

import (
	"testing"
	"time"
)

var sink uint64

// work is a fixed amount of computing, tens of microseconds: timed by its
// size, not by a clock, so a coarse clock cannot stretch it to a tick.
func work() {
	x := sink
	for i := uint64(0); i < 100_000; i++ {
		x = x*6364136223846793005 + i
	}
	sink = x
}

// The fine clock must time intervals far shorter than Windows' clock
// interrupt: tens of microseconds of work must never measure as 0, as most
// would by Go's clock there.
func TestFineClockTimesShortIntervals(t *testing.T) {
	zero := 0
	for i := 0; i < 50; i++ {
		s := fineNow()
		work()
		if fineNow()-s <= 0 {
			zero++
		}
	}
	if zero > 0 {
		t.Errorf("%d of 50 intervals of tens of microseconds measured as 0", zero)
	}
}

func TestFineClockKeepsTime(t *testing.T) {
	s, w := fineNow(), time.Now()
	time.Sleep(20 * time.Millisecond)
	got, want := time.Duration(fineNow()-s), time.Since(w)
	if got < want-5*time.Millisecond || got > want+5*time.Millisecond {
		t.Errorf("the fine clock measured %s while Go's measured %s", got, want)
	}
}
