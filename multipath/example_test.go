package multipath_test

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/dmartsapp/go-net/multipath"
)

// Every device behind this machine's SAN ports, how many ways there are to
// it, and what is wrong.
func Example() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		name := d.Label
		if name == "" {
			name = d.ID
		}
		fmt.Printf("%s %s: %d paths, %d usable, %d independent\n", d.Type, name, len(d.Paths), d.Usable, d.Independent)
		for _, p := range d.Problems {
			fmt.Println("  ", p.Text)
		}
	}
	for _, p := range t.Problems {
		fmt.Println(p.Text)
	}
}

func ExampleList() {
	t, err := multipath.List()
	if errors.Is(err, errors.ErrUnsupported) {
		fmt.Println("only Linux has paths to read")
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(t.Ports), "ports,", len(t.Remotes), "remote ports,", len(t.Devices), "devices")
}

func ExampleOption() {
	// Options combine: everything, local devices too, with their details.
	t, err := multipath.List(multipath.Detailed(), multipath.IncludeLocal())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(t.Devices), "devices")
}

func ExampleDetailed() {
	t, err := multipath.List(multipath.Detailed())
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		fmt.Printf("%s %s %s %s, serial %s, %d bytes\n", d.ID, d.Vendor, d.Model, d.Revision, d.Serial, d.Size)
	}
}

func ExampleIncludeLocal() {
	// With the boot disk and the like: the transport says which they are.
	t, err := multipath.List(multipath.IncludeLocal())
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		if d.Paths[0].Transport == multipath.Local {
			fmt.Println("local:", d.Paths[0].Device)
		}
	}
}

func ExampleRoot() {
	// A copy of another machine's /sys, made there with capture.sh and
	// unpacked here, read on any system.
	t, err := multipath.List(multipath.Root("/tmp/san-host/sys"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(t.Devices), "devices")
}

func ExampleTopology() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range t.Ports {
		fmt.Println("port", p.Host, p.Transport, p.Name, p.State)
	}
	for _, r := range t.Remotes {
		fmt.Println("remote", r.ID, "via", r.Port, r.Name, r.State)
	}
	fmt.Println(len(t.Devices), "devices,", len(t.Problems), "port problems")
}

func ExampleTransport() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	byTransport := map[multipath.Transport]int{}
	for _, d := range t.Devices {
		for _, p := range d.Paths {
			byTransport[p.Transport]++
		}
	}
	fmt.Println("Fibre Channel paths:", byTransport[multipath.FC], "iSCSI:", byTransport[multipath.ISCSI], "NVMe/TCP:", byTransport[multipath.NVMeTCP])
}

func ExamplePort() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range t.Ports {
		if p.Transport == multipath.FC {
			fmt.Printf("%s WWPN %s WWNN %s %s %s fabric %s card %s\n", p.Host, p.Name, p.Node, p.State, p.Speed, p.Fabric, p.Card)
		}
	}
}

func ExampleLinkCounters() {
	t, err := multipath.List(multipath.Detailed())
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range t.Ports {
		if c := p.Counters; c != nil {
			fmt.Printf("%s: %d link failures, %d CRC errors, %d loss of sync, in %s\n", p.Host, c.LinkFailures, c.InvalidCRCs, c.LossOfSync, c.Since)
		}
	}
}

func ExampleRemote() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range t.Remotes {
		if r.Transport == multipath.FC && r.State != "Online" {
			fmt.Printf("%s (%s) via %s is %s\n", r.Name, r.Roles, r.Port, r.State)
		}
	}
}

func ExamplePath() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		fmt.Println(d.ID)
		for _, p := range d.Paths {
			state := "down"
			switch {
			case p.Usable:
				state = "usable"
			case p.Standby:
				state = "standby"
			}
			fmt.Printf("  %s %s %s %s -> %s %s %s\n", p.Device, p.Address, p.Transport, p.From, p.To, p.Access, state)
		}
	}
}

func ExampleDevice() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		if len(d.Paths) == 1 {
			fmt.Println(d.Type, d.ID, "has only one path:", d.Paths[0].Device)
		}
	}
}

func ExampleMatch() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		switch d.Match {
		case multipath.BySerial:
			fmt.Println(d.Paths[0].Device, "matched by serial number only")
		case multipath.Unmatched:
			fmt.Println(d.Paths[0].Device, "has no identifier")
		}
	}
}

func ExampleType() {
	// Tape drives: Linux has no multipath for tape, so each path is a drive
	// of its own to the system - st0 and st1 may be one drive.
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		if d.Type == multipath.Tape && len(d.Paths) > 1 {
			var names []string
			for _, p := range d.Paths {
				names = append(names, p.Device)
			}
			fmt.Println("one tape drive:", strings.Join(names, ", "))
		}
	}
}

func ExampleProblem() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		for _, p := range d.Problems {
			fmt.Printf("[%s] %s\n", p.Kind, p.Text)
		}
	}
}

func ExampleProblemKind() {
	t, err := multipath.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range t.Devices {
		for _, p := range d.Problems {
			if p.Kind == multipath.SinglePath || p.Kind == multipath.SharedCard || p.Kind == multipath.SharedFabric {
				fmt.Println("not redundant:", p.Text)
			}
		}
	}
}

func ExampleGrown() {
	// Whether errors are being counted now: two reads, ten seconds apart.
	before, err := multipath.List(multipath.Detailed())
	if err != nil {
		log.Fatal(err)
	}
	time.Sleep(10 * time.Second)
	after, err := multipath.List(multipath.Detailed())
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range multipath.Grown(before, after) {
		fmt.Println(p.Text)
	}
}
