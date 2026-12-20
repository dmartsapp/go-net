package multipath

import (
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func list(t *testing.T, fixture string, opts ...Option) *Topology {
	t.Helper()
	top, err := List(append([]Option{Root(sysfs(t, fixture))}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return top
}

func kinds(ps []Problem) []ProblemKind {
	var k []ProblemKind
	for _, p := range ps {
		k = append(k, p.Kind)
	}
	return k
}

func devices(top *Topology) map[string]Device {
	m := map[string]Device{}
	for _, d := range top.Devices {
		key := d.ID
		if key == "" {
			key = d.Paths[0].Address
		}
		m[key] = d
	}
	return m
}

func names(ps []Path) []string {
	var s []string
	for _, p := range ps {
		s = append(s, p.Device)
	}
	return s
}

func TestFibreChannelPorts(t *testing.T) {
	top := list(t, "fc.txt")
	if len(top.Ports) != 2 {
		t.Fatalf("ports: %+v", top.Ports)
	}
	p := top.Ports[0]
	want := Port{Transport: FC, Host: "host3", Name: "21:00:00:24:ff:3a:4b:5c", Node: "20:00:00:24:ff:3a:4b:5c",
		State: "Online", Speed: "16 Gbit", Fabric: "10:00:00:05:1e:aa:aa:aa", Card: "0000:05:00.0"}
	if p != want {
		t.Errorf("host3:\n got %+v\nwant %+v", p, want)
	}
	if top.Ports[1].Card != "0000:06:00.0" || top.Ports[1].Fabric != "10:00:00:05:1e:bb:bb:bb" {
		t.Errorf("host4: %+v", top.Ports[1])
	}
	var ids []string
	for _, r := range top.Remotes {
		ids = append(ids, r.ID+"="+r.State)
	}
	if want := []string{"rport-3:0-0=Online", "rport-3:0-1=Not Present", "rport-3:0-2=Online", "rport-4:0-0=Blocked", "rport-4:0-1=Online"}; !slices.Equal(ids, want) {
		t.Errorf("remotes: %v, want %v", ids, want)
	}
	r := top.Remotes[0]
	if r.Port != "host3" || r.Name != "50:06:01:60:3b:20:19:a5" || r.Node != "50:06:01:60:9b:20:19:a5" || r.Address != "0x010200" || r.Roles != "FCP Target" {
		t.Errorf("rport-3:0-0: %+v", r)
	}
	if got := kinds(top.Problems); !slices.Equal(got, []ProblemKind{RemoteDown, RemoteDown}) {
		t.Errorf("problems: %v", top.Problems)
	}
	if !strings.Contains(top.Problems[0].Text, "Not Present: the kernel still remembers it") {
		t.Errorf("Not Present is not explained: %q", top.Problems[0].Text)
	}
}

func TestFibreChannelDevices(t *testing.T) {
	top := list(t, "fc.txt")
	if len(top.Devices) != 4 {
		t.Fatalf("%d devices, want 4 (the local disk left out): %+v", len(top.Devices), top.Devices)
	}
	ds := devices(top)

	lun0 := ds["naa.600601601f2034000000000000000001"]
	if lun0.Label != "mpatha" || lun0.Type != Disk || lun0.Match != ByID {
		t.Errorf("LUN 0: %+v", lun0)
	}
	if got := names(lun0.Paths); !slices.Equal(got, []string{"sdb", "sdc"}) {
		t.Errorf("LUN 0 paths: %v", got)
	}
	p := lun0.Paths[0]
	if !p.Usable || !p.Preferred || p.Transport != FC || p.Host != "host3" || p.From != "21:00:00:24:ff:3a:4b:5c" ||
		p.Remote != "rport-3:0-0" || p.To != "50:06:01:60:3b:20:19:a5" || p.Access != "active/optimized" {
		t.Errorf("LUN 0 first path: %+v", p)
	}
	if lun0.Paths[1].Usable || lun0.Paths[1].Standby || lun0.Paths[1].State != "blocked" {
		t.Errorf("LUN 0 second path should be down: %+v", lun0.Paths[1])
	}
	if lun0.Usable != 1 || lun0.Independent != 1 {
		t.Errorf("LUN 0: usable %d, independent %d", lun0.Usable, lun0.Independent)
	}
	if got := kinds(lun0.Problems); !slices.Equal(got, []ProblemKind{PathDown}) {
		t.Errorf("LUN 0 problems: %v", lun0.Problems)
	} else if want := "disk mpatha: 1 of its 2 paths not working: sdc (4:0:0:0) blocked"; lun0.Problems[0].Text != want {
		t.Errorf("LUN 0 problem:\n got %q\nwant %q", lun0.Problems[0].Text, want)
	}
	if lun0.Vendor != "" || lun0.Size != 0 {
		t.Errorf("details without Detailed: %+v", lun0)
	}

	lun1 := ds["naa.600601601f2034000000000000000002"]
	if got := kinds(lun1.Problems); !slices.Equal(got, []ProblemKind{SinglePath}) {
		t.Errorf("LUN 1 problems (its error totals are no problem on their own): %v", lun1.Problems)
	}
	if p := lun1.Paths[0]; p.IOErrors != 3 || p.Timeouts != 1 {
		t.Errorf("LUN 1 counters: %+v", p)
	}

	tape := ds["naa.500110a000112230"]
	if tape.Type != Tape || !slices.Equal(names(tape.Paths), []string{"st0", "st1"}) {
		t.Errorf("tape: %+v", tape)
	}
	if tape.Usable != 2 || tape.Independent != 2 || len(tape.Problems) != 0 {
		t.Errorf("tape: usable %d, independent %d, problems %v", tape.Usable, tape.Independent, tape.Problems)
	}

	changer := ds["naa.500110a000112231"]
	if changer.Type != Changer || changer.Paths[0].Device != "sg4" || !slices.Equal(kinds(changer.Problems), []ProblemKind{SinglePath}) {
		t.Errorf("changer: %+v", changer)
	}
}

func TestDetailed(t *testing.T) {
	top := list(t, "fc.txt", Detailed())
	c := top.Ports[0].Counters
	if c == nil {
		t.Fatal("no counters with Detailed")
	}
	if c.LinkFailures != 2 || c.InvalidCRCs != 0 || c.CongestionWarnings != -1 || c.Since != 24*time.Hour {
		t.Errorf("counters: %+v", *c)
	}
	if top.Ports[1].Counters == nil || top.Ports[1].Counters.LossOfSync != -1 {
		t.Errorf("host4's missing counters should be -1: %+v", top.Ports[1].Counters)
	}
	if got := kinds(top.Problems); slices.Contains(got, LinkErrors) {
		t.Errorf("link error totals from one read are no problem: %v", top.Problems)
	}
	lun0 := devices(top)["naa.600601601f2034000000000000000001"]
	if lun0.Vendor != "DGC" || lun0.Model != "VRAID" || lun0.Revision != "0533" || lun0.Serial != "APM00001" || lun0.Size != 1<<30 {
		t.Errorf("LUN 0 details: %+v", lun0)
	}
}

func TestIncludeLocal(t *testing.T) {
	top := list(t, "fc.txt", IncludeLocal())
	if len(top.Devices) != 5 {
		t.Fatalf("%d devices, want 5", len(top.Devices))
	}
	d := top.Devices[0]
	if d.Paths[0].Device != "sda" || d.Paths[0].Transport != Local || d.ID != "t10.ATA     QEMU HARDDISK                           QM00001" {
		t.Errorf("local disk: %+v", d)
	}
	if d.Paths[0].From != "" || d.Paths[0].Remote != "" {
		t.Errorf("a local path has no ends: %+v", d.Paths[0])
	}
}

func TestNotLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux has a sysfs")
	}
	if _, err := List(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("List on %s: %v, want errors.ErrUnsupported", runtime.GOOS, err)
	}
}

func TestMissingRoot(t *testing.T) {
	if _, err := List(Root(t.TempDir() + "/none")); err == nil {
		t.Error("no error for a root that does not exist")
	}
}

func TestEmptyRoot(t *testing.T) {
	top, err := List(Root(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if len(top.Ports)+len(top.Remotes)+len(top.Devices)+len(top.Problems) != 0 {
		t.Errorf("an empty tree found %+v", top)
	}
}

func TestGrown(t *testing.T) {
	before := list(t, "fc.txt", Detailed())
	if g := Grown(before, list(t, "fc.txt", Detailed())); len(g) != 0 {
		t.Errorf("two identical reads: %v", g)
	}
	after := list(t, "fc.txt", Detailed())
	for i, d := range after.Devices {
		if d.ID == "naa.600601601f2034000000000000000002" {
			after.Devices[i].Paths[0].IOErrors += 2
		}
	}
	after.Ports[0].Counters.InvalidCRCs += 5
	after.Ports[0].Counters.CongestionWarnings = 9 // not an error counter
	g := Grown(before, after)
	if !slices.Equal(kinds(g), []ProblemKind{PathErrors, LinkErrors}) {
		t.Fatalf("grown: %v", g)
	}
	if want := "disk naa.600601601f2034000000000000000002: path sdd (3:0:0:1) active/optimized counted 2 I/O errors and 0 timeouts"; g[0].Text != want {
		t.Errorf("path errors:\n got %q\nwant %q", g[0].Text, want)
	}
	if want := "Fibre Channel port 21:00:00:24:ff:3a:4b:5c (host3) counted 5 link errors"; g[1].Text != want {
		t.Errorf("link errors:\n got %q\nwant %q", g[1].Text, want)
	}
	// A card that reset its counters is not an error.
	reset := list(t, "fc.txt", Detailed())
	reset.Ports[0].Counters.LinkFailures = 0
	if g := Grown(before, reset); len(g) != 0 {
		t.Errorf("after a reset: %v", g)
	}
}
