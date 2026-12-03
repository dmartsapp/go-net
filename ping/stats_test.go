package ping

import (
	"testing"
	"time"
)

func TestSummarize(t *testing.T) {
	ms := time.Millisecond
	s := Summarize([]Reply{{RTT: 10 * ms}, {RTT: 30 * ms}, {Err: ErrNoReply}, {RTT: 20 * ms}})
	want := Stats{Sent: 4, Received: 3, Min: 10 * ms, Avg: 20 * ms, Max: 30 * ms, StdDev: 8164965 * time.Nanosecond}
	if s.Sent != want.Sent || s.Received != want.Received || s.Min != want.Min || s.Avg != want.Avg || s.Max != want.Max {
		t.Errorf("got %+v, want %+v", s, want)
	}
	if d := s.StdDev - want.StdDev; d < -time.Microsecond || d > time.Microsecond {
		t.Errorf("StdDev %v, want about %v", s.StdDev, want.StdDev)
	}
	if s.Lost() != 1 || s.Loss() != 25 {
		t.Errorf("Lost %d Loss %v, want 1 and 25", s.Lost(), s.Loss())
	}
	if got, want := s.String(), "4 sent, 3 received, 25% loss, rtt min/avg/max/stddev 10.000/20.000/30.000/8.165 ms"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSummarizeNothingAnswered(t *testing.T) {
	if s := Summarize(nil); s != (Stats{}) || s.Loss() != 0 || s.String() != "0 sent, 0 received, 0% loss" {
		t.Errorf("no replies: %+v %q", s, s.String())
	}
	s := Summarize([]Reply{{Err: ErrNoReply}, {Err: ErrNoReply}})
	if s.Received != 0 || s.Min != 0 || s.Loss() != 100 || s.String() != "2 sent, 0 received, 100% loss" {
		t.Errorf("all lost: %+v %q", s, s.String())
	}
}
