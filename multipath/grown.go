package multipath

import "fmt"

// Grown compares two reads of the same machine made some time apart - before
// and after a test, or a few seconds apart - and returns the error counters
// that grew between them: a path's I/O errors and timeouts (PathErrors), and
// a Fibre Channel port's link errors (LinkErrors, when both reads were
// [Detailed]). The counters are totals since the kernel found the device or
// the card last reset them, and some are counted on healthy devices and links
// - the kernel's own probing, a link coming up - so it is their growth that
// says something is wrong now. Paths are matched by address and device name,
// ports by host; one only in after is compared with zero.
func Grown(before, after *Topology) []Problem {
	var out []Problem
	paths := map[string]Path{}
	for _, d := range before.Devices {
		for _, p := range d.Paths {
			paths[p.Address+"\x00"+p.Device] = p
		}
	}
	for _, d := range after.Devices {
		for _, p := range d.Paths {
			b := paths[p.Address+"\x00"+p.Device]
			errs, tmo := max(p.IOErrors-b.IOErrors, 0), max(p.Timeouts-b.Timeouts, 0)
			if errs > 0 || tmo > 0 {
				out = append(out, Problem{Kind: PathErrors, Text: fmt.Sprintf("%s: path %s counted %s and %s", d.name(), describe(p), plural(errs, "I/O error"), plural(tmo, "timeout"))})
			}
		}
	}
	ports := map[string]*LinkCounters{}
	for _, p := range before.Ports {
		ports[p.Host] = p.Counters
	}
	for _, p := range after.Ports {
		if p.Counters == nil {
			continue
		}
		b := ports[p.Host]
		if b == nil {
			b = &LinkCounters{}
		}
		n := grew(p.Counters.LinkFailures, b.LinkFailures) + grew(p.Counters.LossOfSync, b.LossOfSync) +
			grew(p.Counters.LossOfSignal, b.LossOfSignal) + grew(p.Counters.PrimitiveSequenceErrors, b.PrimitiveSequenceErrors) +
			grew(p.Counters.InvalidTxWords, b.InvalidTxWords) + grew(p.Counters.InvalidCRCs, b.InvalidCRCs) +
			grew(p.Counters.ErrorFrames, b.ErrorFrames)
		if n > 0 {
			out = append(out, Problem{Kind: LinkErrors, Text: fmt.Sprintf("Fibre Channel port %s (%s) counted %s", p.Name, p.Host, plural(n, "link error"))})
		}
	}
	return out
}

// grew is how much a counter grew; 0 for a counter not kept (-1) or reset.
func grew(after, before int64) int64 {
	if after < 0 {
		return 0
	}
	return max(after-max(before, 0), 0)
}
