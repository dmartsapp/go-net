package udp

import (
	"encoding/hex"
	"fmt"
	"math"
	"time"
)

// Stats sums up a run.
type Stats struct {
	Probes       int // probes that finished
	Open         int // a reply came back
	Closed       int // port unreachable
	OpenFiltered int // nothing came back in time
	Failed       int // could not be made

	// Reply times of the open probes (StdDev is the population standard
	// deviation). Zero when none was open.
	Min, Avg, Max, StdDev time.Duration
}

// Summarize sums up the results of a run, such as [Prober.Run] returns,
// counting each State. Results for several destinations are summed
// together; pass one destination's results to sum up only it. Summarize of
// no results is the zero Stats.
func Summarize(results []Result) Stats {
	var s Stats
	var sum float64
	for _, r := range results {
		s.Probes++
		switch r.State {
		case Closed:
			s.Closed++
			continue
		case OpenFiltered:
			s.OpenFiltered++
			continue
		case Failed:
			s.Failed++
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
		if r.State == Open {
			d := float64(r.Took) - mean
			squares += d * d
		}
	}
	s.Avg = time.Duration(mean)
	s.StdDev = time.Duration(math.Sqrt(squares / float64(s.Open)))
	return s
}

// String formats s on one line, with times in milliseconds:
//
//	3 probes, 2 open, 0 closed, 1 open|filtered, 0 failed, reply min/avg/max/stddev 10.112/11.034/12.481/0.981 ms
//
// The reply part is left out when no probe was open.
func (s Stats) String() string {
	out := fmt.Sprintf("%d probes, %d open, %d closed, %d open|filtered, %d failed", s.Probes, s.Open, s.Closed, s.OpenFiltered, s.Failed)
	if s.Open > 0 {
		ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
		out += fmt.Sprintf(", reply min/avg/max/stddev %.3f/%.3f/%.3f/%.3f ms", ms(s.Min), ms(s.Avg), ms(s.Max), ms(s.StdDev))
	}
	return out
}

// ParseHex reads a payload written as hex digits: pairs of digits in either
// case, with spaces and colons ignored wherever they fall, so "00010203ff",
// "00 01 02 03 FF" and "00:01:02:03:ff" are the same five bytes. It refuses what
// it cannot read rather than guess: no digits at all, an odd number of them, a
// character that is not a hex digit (a "0x" prefix included), or more bytes
// than one datagram carries.
func ParseHex(s string) ([]byte, error) {
	digits := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r == ' ' || r == ':':
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
			digits = append(digits, byte(r)) //nolint:gosec // G115: an ASCII hex digit, checked above
		default:
			return nil, fmt.Errorf("%q is not a hex digit (write the bytes as 00010203ff, 00 01 02 03 ff or 00:01:02:03:ff)", r)
		}
	}
	switch {
	case len(digits) == 0:
		return nil, fmt.Errorf("no bytes: give at least one, as two hex digits")
	case len(digits)%2 != 0:
		return nil, fmt.Errorf("%d hex digits, an odd number: every byte is two digits", len(digits))
	case len(digits)/2 > MaxPayload:
		return nil, fmt.Errorf("%d bytes, but one datagram carries at most %d", len(digits)/2, MaxPayload)
	}
	out := make([]byte, len(digits)/2)
	if _, err := hex.Decode(out, digits); err != nil {
		return nil, err
	}
	return out, nil
}
