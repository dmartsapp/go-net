package multipath

import (
	"fmt"
	"slices"
	"strings"
)

// devices puts the paths together: one Device for each identifier (or
// vendor, model and serial), each unmatched path a Device of its own.
func (r *reader) devices() []Device {
	var keys []string
	groups := map[string][]found{}
	for i, f := range r.paths {
		key := ""
		switch {
		case f.id != "":
			key = "id\x00" + f.id
		case f.serial != "":
			key = "serial\x00" + f.serial
		default:
			key = fmt.Sprintf("none\x00%d", i)
		}
		if _, ok := groups[key]; !ok {
			keys = append(keys, key)
		}
		groups[key] = append(groups[key], f)
	}
	devices := make([]Device, 0, len(keys))
	for _, key := range keys {
		fs := groups[key]
		slices.SortFunc(fs, func(a, b found) int { return natural(a.path.Address, b.path.Address) })
		d := Device{ID: fs[0].id, Type: fs[0].typ, Match: ByID}
		switch {
		case fs[0].id == "" && fs[0].serial != "":
			d.Match = BySerial
		case fs[0].id == "":
			d.Match = Unmatched
		}
		for _, f := range fs {
			p := f.path
			p.Usable, p.Standby = health(p)
			if p.Usable {
				d.Usable++
			} else if p.Standby {
				d.Standby++
			}
			if d.Label == "" {
				d.Label = f.label
			}
			d.Paths = append(d.Paths, p)
		}
		if r.s.detailed {
			r.details(&d, fs[0])
		}
		d.Independent = r.independent(d.Paths)
		d.Problems = r.deviceProblems(d)
		devices = append(devices, d)
	}
	return devices
}

// health says whether I/O can go down a path now, and else whether it is a
// working path the storage keeps in reserve.
func health(p Path) (usable, standby bool) {
	switch p.State {
	case "running", "live":
	default:
		return false, false
	}
	switch p.Access {
	case "standby", "transitioning", "change":
		return false, true
	case "unavailable", "offline", "inaccessible", "persistent-loss":
		return false, false
	}
	return true, false
}

// independent is how many of the working paths share no card and, for Fibre
// Channel, no fabric. A path whose card is not known counts as its port.
func (r *reader) independent(paths []Path) int {
	cards, fabrics := map[string]bool{}, map[string]bool{}
	for _, p := range paths {
		if !p.Usable && !p.Standby {
			continue
		}
		port := r.ports[p.Host]
		c, f := "port\x00"+p.Host, "port\x00"+p.Host
		if port != nil && port.Card != "" {
			c = slot(port.Card)
		}
		if port != nil && port.Fabric != "" {
			f = port.Fabric
		}
		cards[c], fabrics[f] = true, true
	}
	return min(len(cards), len(fabrics))
}

func (r *reader) details(d *Device, f found) {
	if f.nvme {
		ctrl := "class/nvme/" + f.path.Host
		d.Model = r.t.read(ctrl + "/model")
		d.Serial = r.t.read(ctrl + "/serial")
		d.Revision = r.t.read(ctrl + "/firmware_rev")
	} else {
		d.Vendor = r.t.read(f.dir + "/vendor")
		d.Model = r.t.read(f.dir + "/model")
		d.Revision = r.t.read(f.dir + "/rev")
		d.Serial = vpdSerial(r.t.bytes(f.dir + "/vpd_pg80"))
	}
	d.Size = r.size(f)
}

func (r *reader) deviceProblems(d Device) []Problem {
	var out []Problem
	add := func(k ProblemKind, format string, a ...any) {
		out = append(out, Problem{Kind: k, Text: fmt.Sprintf(format, a...)})
	}
	name := d.name()
	working := d.Usable + d.Standby
	switch {
	case d.Match == Unmatched:
		add(NoIdentifier, "%s has no identifier, so it cannot be told whether it is on other paths", name)
	case len(d.Paths) == 1:
		add(SinglePath, "%s has only one path: %s", name, describe(d.Paths[0]))
	}
	if d.Usable == 0 {
		if d.Standby > 0 {
			add(NoPath, "%s has no active path, only %d in standby", name, d.Standby)
		} else {
			add(NoPath, "%s has no working path", name)
		}
	}
	if down := len(d.Paths) - working; down > 0 && working > 0 {
		var which []string
		for _, p := range d.Paths {
			if !p.Usable && !p.Standby {
				which = append(which, describe(p))
			}
		}
		add(PathDown, "%s: %d of its %d paths not working: %s", name, down, len(d.Paths), strings.Join(which, "; "))
	}
	if working >= 2 && d.Independent == 1 {
		if r.sharedCard(d.Paths) {
			add(SharedCard, "%s: its %d working paths all go through one card, which is a single point of failure", name, working)
		} else {
			add(SharedFabric, "%s: its %d working paths are all on one fabric, which is a single point of failure", name, working)
		}
	}
	return out
}

// sharedCard says whether the working paths all leave through one card.
func (r *reader) sharedCard(paths []Path) bool {
	seen := ""
	for _, p := range paths {
		if !p.Usable && !p.Standby {
			continue
		}
		c := "port\x00" + p.Host
		if port := r.ports[p.Host]; port != nil && port.Card != "" {
			c = slot(port.Card)
		}
		if seen != "" && c != seen {
			return false
		}
		seen = c
	}
	return true
}

// name is how a device is named in its problems: its label or identifier,
// with what it is.
func (d Device) name() string {
	id := d.Label
	if id == "" {
		id = d.ID
	}
	if id == "" && len(d.Paths) > 0 {
		id = d.Paths[0].Device
	}
	return fmt.Sprintf("%s %s", d.Type, id)
}

func describe(p Path) string {
	s := p.Device
	if s == "" {
		s = p.Address
	} else {
		s += " (" + p.Address + ")"
	}
	if p.State != "" && p.State != "running" && p.State != "live" {
		s += " " + p.State
	} else if p.Access != "" {
		s += " " + p.Access
	}
	return s
}

func plural(n int64, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// portProblems are the ports' and remotes' own: a port down, a remote port
// lost.
func portProblems(t *Topology) []Problem {
	var out []Problem
	for _, p := range t.Ports {
		if p.Transport == FC && p.State != "" && p.State != "Online" {
			out = append(out, Problem{Kind: PortDown, Text: fmt.Sprintf("Fibre Channel port %s (%s) is %s", p.Name, p.Host, p.State)})
		}
	}
	for _, rem := range t.Remotes {
		bad := false
		switch rem.Transport {
		case FC:
			bad = rem.State != "Online" && rem.State != "" && (rem.Roles == "" || strings.Contains(rem.Roles, "Target"))
		case ISCSI:
			bad = rem.State != "LOGGED_IN" && rem.State != ""
		case NVMeTCP, NVMeFC, NVMeRDMA, NVMeLoop:
			bad = rem.State != "live" && rem.State != ""
		}
		if !bad {
			continue
		}
		text := fmt.Sprintf("remote port %s (%s) via %s is %s", rem.Name, rem.ID, rem.Port, rem.State)
		if rem.State == "Not Present" {
			text += ": the kernel still remembers it, but its devices are gone"
		}
		out = append(out, Problem{Kind: RemoteDown, Text: text})
	}
	return out
}

func sortTopology(t *Topology) {
	slices.SortStableFunc(t.Ports, func(a, b Port) int { return natural(a.Host, b.Host) })
	slices.SortStableFunc(t.Remotes, func(a, b Remote) int { return natural(a.ID, b.ID) })
	slices.SortStableFunc(t.Devices, func(a, b Device) int {
		return natural(a.Paths[0].Address, b.Paths[0].Address)
	})
}
