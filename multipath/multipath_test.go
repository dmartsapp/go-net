package multipath

import (
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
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

// Fibre Channel and SAS are not read: each port is named, and the devices
// behind it are left out - never shown as the machine's own.
func TestNotRead(t *testing.T) {
	top := list(t, "fc.txt")
	if len(top.Ports)+len(top.Remotes)+len(top.Devices) != 0 {
		t.Errorf("Fibre Channel read: %+v", top)
	}
	if got := kinds(top.Problems); !slices.Equal(got, []ProblemKind{NotRead, NotRead}) {
		t.Fatalf("problems: %v", top.Problems)
	}
	if want := "host3 is a Fibre Channel port: not read, and the devices behind it are left out - go-net has not been run on Fibre Channel hardware"; top.Problems[0].Text != want {
		t.Errorf("not read:\n got %q\nwant %q", top.Problems[0].Text, want)
	}
	local := list(t, "fc.txt", IncludeLocal(), Detailed())
	if len(local.Devices) != 1 || local.Devices[0].Paths[0].Device != "sda" || local.Devices[0].Paths[0].Transport != Local {
		t.Errorf("with IncludeLocal, only the machine's own disk: %+v", local.Devices)
	}
	if d := local.Devices[0]; d.ID != "t10.ATA     QEMU HARDDISK                           QM00001" || d.Paths[0].From != "" || d.Paths[0].Remote != "" {
		t.Errorf("local disk: %+v", d)
	}

	sas := list(t, "sas.txt", IncludeLocal())
	if len(sas.Devices) != 0 || !slices.Equal(kinds(sas.Problems), []ProblemKind{NotRead, NotRead}) || !strings.HasPrefix(sas.Problems[1].Text, "host3 is a SAS port: not read") {
		t.Errorf("SAS: devices %+v, problems %v", sas.Devices, sas.Problems)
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
	before := list(t, "iscsi.txt")
	if g := Grown(before, list(t, "iscsi.txt")); len(g) != 0 {
		t.Errorf("two identical reads: %v", g)
	}
	after := list(t, "iscsi.txt")
	after.Devices[0].Paths[0].IOErrors += 2
	g := Grown(before, after)
	if !slices.Equal(kinds(g), []ProblemKind{PathErrors}) {
		t.Fatalf("grown: %v", g)
	}
	if want := "disk naa.6001405aaaabbbbccccddddeeeeffff0: path sdb (7:0:0:0) active/optimized counted 2 I/O errors and 0 timeouts"; g[0].Text != want {
		t.Errorf("path errors:\n got %q\nwant %q", g[0].Text, want)
	}
	// A device found again starts counting from zero: that is no error.
	before.Devices[0].Paths[0].Timeouts = 5
	if g := Grown(before, list(t, "iscsi.txt")); len(g) != 0 {
		t.Errorf("after a counter went down: %v", g)
	}
}
