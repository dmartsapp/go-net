package ping

import (
	"fmt"
	"math"
	"time"
)

// Stats sums up a run, as ping(8) does at the end.
type Stats struct {
	Sent     int // requests
	Received int // echo replies

	// Round-trip times of the echo replies (StdDev is the population standard
	// deviation, ping(8)'s mdev). Zero when there are none.
	Min, Avg, Max, StdDev time.Duration
}

// Summarize sums up the replies of a run, such as [Pinger.Run] returns: every
// reply counts as sent, and those with a nil Err as received. Replies to
// several addresses are summed together; to sum up one address, pass only
// its replies. Summarize of no replies is the zero Stats.
func Summarize(replies []Reply) Stats {
	var s Stats
	var sum float64
	for _, r := range replies {
		s.Sent++
		if r.Err != nil {
			continue
		}
		s.Received++
		if s.Received == 1 || r.RTT < s.Min {
			s.Min = r.RTT
		}
		s.Max = max(s.Max, r.RTT)
		sum += float64(r.RTT)
	}
	if s.Received == 0 {
		return s
	}
	mean := sum / float64(s.Received)
	var squares float64
	for _, r := range replies {
		if r.Err == nil {
			d := float64(r.RTT) - mean
			squares += d * d
		}
	}
	s.Avg = time.Duration(mean)
	s.StdDev = time.Duration(math.Sqrt(squares / float64(s.Received)))
	return s
}

// Lost is the number of requests without an echo reply.
func (s Stats) Lost() int { return s.Sent - s.Received }

// Loss is the share of requests without an echo reply, in percent: 0 to 100
// (25 means one in four was lost). It is 0 when nothing was sent.
func (s Stats) Loss() float64 {
	if s.Sent == 0 {
		return 0
	}
	return 100 * float64(s.Lost()) / float64(s.Sent)
}

// String formats s like the last lines of ping(8), on one line, with times in
// milliseconds:
//
//	4 sent, 3 received, 25% loss, rtt min/avg/max/stddev 10.112/11.034/12.481/0.981 ms
//
// The rtt part is left out when nothing was received.
func (s Stats) String() string {
	out := fmt.Sprintf("%d sent, %d received, %.4g%% loss", s.Sent, s.Received, s.Loss())
	if s.Received > 0 {
		ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
		out += fmt.Sprintf(", rtt min/avg/max/stddev %.3f/%.3f/%.3f/%.3f ms", ms(s.Min), ms(s.Avg), ms(s.Max), ms(s.StdDev))
	}
	return out
}
