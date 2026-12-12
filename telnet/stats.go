package telnet

import (
	"fmt"
	"math"
	"time"
)

// Stats sums up a run.
type Stats struct {
	Attempts int // attempts that finished
	Open     int // attempts whose connection opened

	// Connection times of the attempts that opened (StdDev is the population
	// standard deviation). Zero when none did.
	Min, Avg, Max, StdDev time.Duration
}

// Summarize sums up the results of a run, such as [Checker.Run] returns:
// every result is an attempt, and those with a nil Err opened. Results for
// several destinations are summed together; pass one destination's results
// to sum up only it. Summarize of no results is the zero Stats.
func Summarize(results []Result) Stats {
	var s Stats
	var sum float64
	for _, r := range results {
		s.Attempts++
		if r.Err != nil {
			continue
		}
		s.Open++
		if s.Open == 1 || r.Took < s.Min {
			s.Min = r.Took
		}
		s.Max = max(s.Max, r.Took)
		sum += float64(r.Took)
	}
	if s.Open == 0 {
		return s
	}
	mean := sum / float64(s.Open)
	var squares float64
	for _, r := range results {
		if r.Err == nil {
			d := float64(r.Took) - mean
			squares += d * d
		}
	}
	s.Avg = time.Duration(mean)
	s.StdDev = time.Duration(math.Sqrt(squares / float64(s.Open)))
	return s
}

// Failed is the number of attempts whose connection did not open.
func (s Stats) Failed() int { return s.Attempts - s.Open }

// String formats s on one line, with times in milliseconds:
//
//	3 attempts, 2 open, 1 failed, connect min/avg/max/stddev 10.112/11.034/12.481/0.981 ms
//
// The connect part is left out when no attempt opened.
func (s Stats) String() string {
	out := fmt.Sprintf("%d attempts, %d open, %d failed", s.Attempts, s.Open, s.Failed())
	if s.Open > 0 {
		ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
		out += fmt.Sprintf(", connect min/avg/max/stddev %.3f/%.3f/%.3f/%.3f ms", ms(s.Min), ms(s.Avg), ms(s.Max), ms(s.StdDev))
	}
	return out
}
