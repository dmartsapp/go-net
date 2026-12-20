// Command multipath shows the multipath module: the paths from this machine
// to its SAN storage, as any user - ports, remote ports, devices with every
// path to them, and what is wrong.
//
//	go run ./multipath                    # Fibre Channel, iSCSI, SAS, NVMe over fabrics
//	go run ./multipath local              # and the devices attached to this machine itself
//	go run ./multipath detailed           # with device details and FC link counters
//	go run ./multipath root=/tmp/copy/sys # a copy of another machine's /sys (capture.sh)
//	go run ./multipath json
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/dmartsapp/go-net/multipath"
)

func main() {
	var opts []multipath.Option
	asJSON := false
	for _, a := range os.Args[1:] {
		switch {
		case a == "local":
			opts = append(opts, multipath.IncludeLocal())
		case a == "detailed":
			opts = append(opts, multipath.Detailed())
		case a == "json":
			asJSON = true
		case strings.HasPrefix(a, "root="):
			opts = append(opts, multipath.Root(strings.TrimPrefix(a, "root=")))
		default:
			fmt.Fprintln(os.Stderr, "usage: multipath [local] [detailed] [json] [root=DIR]")
			os.Exit(2)
		}
	}
	t, err := multipath.List(opts...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(t); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	for _, p := range t.Ports {
		fmt.Printf("port   %-7s %-9s %s", p.Host, p.Transport, p.Name)
		for _, f := range []struct{ k, v string }{{"node", p.Node}, {"address", p.Address}, {"state", p.State}, {"speed", p.Speed}, {"fabric", p.Fabric}, {"card", p.Card}} {
			if f.v != "" {
				fmt.Printf(" %s=%s", f.k, f.v)
			}
		}
		fmt.Println()
		if c := p.Counters; c != nil {
			fmt.Printf("         link failures %d, loss of sync %d, loss of signal %d, invalid CRCs %d, error frames %d (since %s)\n",
				c.LinkFailures, c.LossOfSync, c.LossOfSignal, c.InvalidCRCs, c.ErrorFrames, c.Since)
		}
	}
	for _, r := range t.Remotes {
		fmt.Printf("remote %-12s via %-7s %s %s %s\n", r.ID, r.Port, r.Name, r.Address, r.State)
	}
	for _, d := range t.Devices {
		name := d.ID
		if d.Label != "" {
			name = d.Label + " " + d.ID
		}
		fmt.Printf("\n%s %s: %d paths, %d usable, %d standby, %d independent (match: %s)\n", d.Type, name, len(d.Paths), d.Usable, d.Standby, d.Independent, d.Match)
		if d.Vendor+d.Model+d.Serial != "" || d.Size > 0 {
			fmt.Printf("  %s %s %s serial %s, %d bytes\n", d.Vendor, d.Model, d.Revision, d.Serial, d.Size)
		}
		for _, p := range d.Paths {
			fmt.Printf("  %-10s %-9s %-9s %s -> %s  %s %s", p.Device, p.Address, p.Transport, p.From, p.To, p.State, p.Access)
			if p.IOErrors+p.Timeouts > 0 {
				fmt.Printf(" errors=%d timeouts=%d", p.IOErrors, p.Timeouts)
			}
			fmt.Println()
		}
		for _, p := range d.Problems {
			fmt.Printf("  ! %s\n", p.Text)
		}
	}
	for _, p := range t.Problems {
		fmt.Printf("\n! %s", p.Text)
	}
	if len(t.Problems) > 0 {
		fmt.Println()
	}
}
