package multipath

import (
	"slices"
	"strings"
	"testing"
)

func TestSharedCardAndFabric(t *testing.T) {
	top := list(t, "fc-shared.txt")
	ds := devices(top)
	a := ds["naa.600a0b800000000000000000000000a1"]
	if a.Usable != 2 || a.Independent != 1 || !slices.Equal(kinds(a.Problems), []ProblemKind{SharedCard}) {
		t.Errorf("two ports of one card: usable %d, independent %d, %v", a.Usable, a.Independent, a.Problems)
	}
	b := ds["naa.600a0b800000000000000000000000b1"]
	if b.Usable != 2 || b.Independent != 1 || !slices.Equal(kinds(b.Problems), []ProblemKind{SharedFabric}) {
		t.Errorf("two cards on one fabric: usable %d, independent %d, %v", b.Usable, b.Independent, b.Problems)
	}
	if !slices.Equal(kinds(top.Problems), []ProblemKind{PortDown}) || !strings.Contains(top.Problems[0].Text, "21:00:00:00:00:00:00:08 (host8) is Linkdown") {
		t.Errorf("port problems: %v", top.Problems)
	}
}

func TestISCSI(t *testing.T) {
	top := list(t, "iscsi.txt")
	var ports []string
	for _, p := range top.Ports {
		ports = append(ports, p.Host+" "+string(p.Transport)+" "+p.Address+" "+p.Card)
	}
	if want := []string{"host7 iscsi 10.10.1.110 0000:00:12.0", "host8 iscsi 10.10.2.110 0000:00:13.0", "host9 iscsi 10.10.1.110 0000:00:12.0"}; !slices.Equal(ports, want) {
		t.Errorf("ports:\n got %q\nwant %q", ports, want)
	}
	if top.Ports[0].Name != "iqn.1993-08.org.debian:01:jh2" {
		t.Errorf("initiator: %q", top.Ports[0].Name)
	}
	var remotes []string
	for _, r := range top.Remotes {
		remotes = append(remotes, r.ID+" "+r.Port+" "+r.Address+" "+r.State)
	}
	if want := []string{"session1 host7 10.10.1.10:3260 LOGGED_IN", "session2 host8 10.10.2.10:3260 LOGGED_IN", "session3 host9 10.10.1.10:3260 FAILED"}; !slices.Equal(remotes, want) {
		t.Errorf("remotes:\n got %q\nwant %q", remotes, want)
	}
	ds := devices(top)
	lun0 := ds["naa.6001405aaaabbbbccccddddeeeeffff0"]
	if lun0.Usable != 1 || lun0.Standby != 1 || lun0.Independent != 2 || len(lun0.Problems) != 0 {
		t.Errorf("LUN 0 (one active, one standby, two NICs): usable %d, standby %d, independent %d, %v", lun0.Usable, lun0.Standby, lun0.Independent, lun0.Problems)
	}
	if p := lun0.Paths[1]; p.Usable || !p.Standby || p.To != "iqn.2003-01.org.linux-iscsi.sanlab:disks" {
		t.Errorf("standby path: %+v", p)
	}
	lun1 := ds["naa.60014051111222233334444555566660"]
	if !slices.Equal(kinds(lun1.Problems), []ProblemKind{SinglePath, NoPath}) {
		t.Errorf("LUN 1: %v", lun1.Problems)
	}
	if !slices.Equal(kinds(top.Problems), []ProblemKind{RemoteDown}) {
		t.Errorf("problems: %v", top.Problems)
	}
}

func TestNVMe(t *testing.T) {
	top := list(t, "nvme.txt")
	if len(top.Ports) != 2 || len(top.Remotes) != 2 || len(top.Devices) != 1 {
		t.Fatalf("ports %d, remotes %d, devices %d; want 2, 2, 1 (the PCIe drive left out)", len(top.Ports), len(top.Remotes), len(top.Devices))
	}
	p := top.Ports[0]
	if p.Transport != NVMeTCP || p.Host != "nvme1" || p.Address != "10.10.1.110" || p.Card != "0000:00:12.0" ||
		p.Name != "nqn.2014-08.org.nvmexpress:uuid:5a7e1a3b-0000-4000-8000-000000000001" {
		t.Errorf("port: %+v", p)
	}
	if r := top.Remotes[1]; r.Address != "traddr=10.10.2.10,trsvcid=4420" || r.Name != "nqn.2026-12.app.dmarts:sanlab" || r.State != "live" {
		t.Errorf("remote: %+v", r)
	}
	d := top.Devices[0]
	if d.ID != "eui.0025385a91b0beef" || d.Label != "nvme1n1" || d.Type != Disk {
		t.Errorf("namespace: %+v", d)
	}
	if !slices.Equal(names(d.Paths), []string{"nvme1c1n1", "nvme1c2n1"}) || d.Paths[0].Address != "nvme1/1" || d.Paths[1].Access != "non-optimized" {
		t.Errorf("paths: %+v", d.Paths)
	}
	if d.Usable != 2 || d.Independent != 2 || len(d.Problems) != 0 {
		t.Errorf("usable %d, independent %d, %v", d.Usable, d.Independent, d.Problems)
	}
	det := list(t, "nvme.txt", Detailed()).Devices[0]
	if det.Model != "Linux" || det.Serial != "4e0a1b2c3d4e5f60" || det.Revision != "6.12.0" || det.Size != 4194304*512 {
		t.Errorf("details: %+v", det)
	}
	all := list(t, "nvme.txt", IncludeLocal())
	if len(all.Devices) != 2 || all.Devices[0].Paths[0].Device != "nvme0n1" || all.Devices[0].Paths[0].Transport != Local {
		t.Errorf("with the PCIe drive: %+v", all.Devices)
	}
}

func TestLocalMatching(t *testing.T) {
	if top := list(t, "local.txt"); len(top.Devices) != 0 {
		t.Errorf("local devices without IncludeLocal: %+v", top.Devices)
	}
	top := list(t, "local.txt", IncludeLocal())
	var got []string
	for _, d := range top.Devices {
		got = append(got, string(d.Match)+" "+d.ID+" "+strings.Join(names(d.Paths), ","))
	}
	want := []string{
		"id naa.5333333000000000 sdb,sdf",
		"serial  sdc,sdg",
		"none  sdd",
		"id naa.6001405f00000000000000000000abcd sde,sdi",
		"none  sdh",
	}
	if !slices.Equal(got, want) {
		t.Errorf("devices:\n got %q\nwant %q", got, want)
	}
	for _, d := range top.Devices {
		if d.Match == Unmatched && !slices.Equal(kinds(d.Problems), []ProblemKind{NoIdentifier}) {
			t.Errorf("%s: %v", d.Paths[0].Device, d.Problems)
		}
		if d.Match != Unmatched && (d.Independent != 2 || len(d.Problems) != 0) {
			t.Errorf("%s: independent %d, %v", d.Paths[0].Device, d.Independent, d.Problems)
		}
	}
}

// A real capture: what the module finds on a VM with no SAN.
func TestRealCapture(t *testing.T) {
	if top := list(t, "qemu.txt"); len(top.Devices)+len(top.Ports)+len(top.Remotes) != 0 {
		t.Errorf("a machine with no SAN: %+v", top)
	}
	top := list(t, "qemu.txt", IncludeLocal(), Detailed())
	if len(top.Devices) != 2 {
		t.Fatalf("devices: %+v", top.Devices)
	}
	disk, dvd := top.Devices[0], top.Devices[1]
	if disk.Paths[0].Device != "sda" || disk.Type != Disk || disk.Match != Unmatched || disk.ID != "" ||
		disk.Model != "QEMU HARDDISK" || disk.Vendor != "QEMU" || disk.Size != 104857600*512 {
		t.Errorf("disk: %+v", disk)
	}
	if disk.Paths[0].IOErrors != 7 || !slices.Equal(kinds(disk.Problems), []ProblemKind{NoIdentifier}) {
		t.Errorf("disk counters and problems: %+v %v", disk.Paths[0], disk.Problems)
	}
	if dvd.Paths[0].Device != "sr0" || dvd.Type != CDROM || dvd.Paths[0].Timeouts != 6 {
		t.Errorf("dvd: %+v", dvd)
	}
}

func TestSAS(t *testing.T) {
	top := list(t, "sas.txt")
	var ports []string
	for _, p := range top.Ports {
		ports = append(ports, p.Host+" "+string(p.Transport)+" "+p.Name+" "+p.Card)
	}
	if want := []string{"host2 sas 0x500605b0000272b0 0000:02:00.0", "host3 sas 0x500605b0000272c0 0000:03:00.0"}; !slices.Equal(ports, want) {
		t.Errorf("ports:\n got %q\nwant %q", ports, want)
	}
	if len(top.Remotes) != 3 || top.Remotes[0].ID != "end_device-2:0" || top.Remotes[0].Port != "host2" || top.Remotes[0].Name != "0x5000c50012345679" {
		t.Errorf("remotes: %+v", top.Remotes)
	}
	ds := devices(top)
	dual := ds["naa.5000c50012345678"]
	if !slices.Equal(names(dual.Paths), []string{"sdb", "sdc"}) || dual.Usable != 2 || dual.Independent != 2 || len(dual.Problems) != 0 {
		t.Errorf("dual-ported disk: %+v", dual)
	}
	if p := dual.Paths[1]; p.Transport != SAS || p.Remote != "end_device-3:0" || p.To != "0x5000c5001234567a" {
		t.Errorf("second path: %+v", p)
	}
	single := ds["naa.5000c500abcdef00"]
	if !slices.Equal(kinds(single.Problems), []ProblemKind{SinglePath}) {
		t.Errorf("single-ported disk: %v", single.Problems)
	}
}
