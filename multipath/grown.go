package multipath

import "fmt"

// Grown compares two reads of the same machine made some time apart - before
// and after a test, or a few seconds apart - and returns the paths whose I/O
// errors or timeouts grew between them (PathErrors). The counters are totals
// since the kernel found the device, and some are counted on healthy devices
// - the kernel's own probing, a drive with no medium - so it is their growth
// that says something is wrong now. Paths are matched by address and device
// name; one only in after is compared with zero, and a counter that went down
// (the device was found again) is no error.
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
	return out
}
