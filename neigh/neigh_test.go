package neigh

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func TestStateString(t *testing.T) {
	for s, want := range map[State]string{
		0: "", Reachable: "REACHABLE", Incomplete: "INCOMPLETE", Stale: "STALE", Delay: "DELAY", Probing: "PROBE",
		Failed: "FAILED", NoARP: "NOARP", Permanent: "PERMANENT", Stale | Permanent: "STALE|PERMANENT",
	} {
		if s.String() != want {
			t.Errorf("%#x: %q, want %q", uint16(s), s.String(), want)
		}
	}
}

func TestStateUsable(t *testing.T) {
	for s, want := range map[State]bool{Reachable: true, Stale: true, Permanent: true, 0: true, Failed: false, Incomplete: false, Stale | Failed: false} {
		if s.Usable() != want {
			t.Errorf("%v: Usable %v", s, s.Usable())
		}
	}
}

func TestHardware(t *testing.T) {
	if hardware(nil) != nil || hardware(make([]byte, 6)) != nil {
		t.Error("none and all zeros are nil")
	}
	b := []byte{2, 0, 0, 0, 0, 1}
	h := hardware(b)
	b[0] = 9
	if h.String() != "02:00:00:00:00:01" {
		t.Errorf("%v: hardware must copy", h)
	}
	if hardware([]byte{0, 0x1b, 0x21, 0x3a, 0x4f, 0x5e, 0x60, 0x71}).String() != "00:1b:21:3a:4f:5e:60:71" {
		t.Error("an EUI-64")
	}
}

func TestFind(t *testing.T) {
	table := []Neighbour{
		{Addr: netip.MustParseAddr("fe80::1%en0"), Index: 4},
		{Addr: netip.MustParseAddr("192.0.2.1"), Index: 4},
		{Addr: netip.MustParseAddr("192.0.2.1"), Index: 5, Interface: "en1"},
	}
	if n, ok := find(table, 5, netip.MustParseAddr("::ffff:192.0.2.1")); !ok || n.Interface != "en1" {
		t.Errorf("mapped address on index 5: %+v %v", n, ok)
	}
	if _, ok := find(table, 4, netip.MustParseAddr("fe80::1")); !ok {
		t.Error("the zone does not stop a match")
	}
	if _, ok := find(table, 6, netip.MustParseAddr("192.0.2.1")); ok {
		t.Error("another interface")
	}
}

// The live table is readable as any user wherever it is supported.
func TestTable(t *testing.T) {
	table, err := Table()
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range table {
		if !n.Addr.IsValid() || n.Addr.IsMulticast() || n.Index == 0 {
			t.Errorf("not a neighbour: %+v", n)
		}
		if got, ok, err := Lookup(n.Addr, On(n.Interface)); n.Interface != "" && (err != nil || !ok || got.Addr != n.Addr) {
			t.Errorf("Lookup(%v, On(%s)) = %+v %v %v", n.Addr, n.Interface, got, ok, err)
		}
		if _, ok, err := Lookup(n.Addr); err != nil || !ok {
			t.Errorf("Lookup(%v) on any interface: %v %v", n.Addr, ok, err)
		}
	}
	if _, _, err := Lookup(netip.MustParseAddr("192.0.2.1"), On("gonet-nonesuch")); err == nil {
		t.Error("no such interface, no error")
	}
	if _, ok, err := Lookup(netip.MustParseAddr("192.0.2.254")); ok || err != nil {
		t.Errorf("no such neighbour: %v %v", ok, err)
	}
	t.Logf("%d neighbours", len(table))
}

func TestInvalidAddress(t *testing.T) {
	if _, _, err := ProbeAsRoot(netip.Addr{}, time.Millisecond); !errors.Is(err, errInvalid) {
		t.Errorf("Probe: %v", err)
	}
	if _, _, err := Lookup(netip.Addr{}); !errors.Is(err, errInvalid) {
		t.Errorf("Lookup: %v", err)
	}
	if runtime.GOOS == "linux" {
		if err := AnnounceAsRoot(netip.Addr{}); !errors.Is(err, errInvalid) {
			t.Errorf("Announce: %v", err)
		}
	}
}

func TestChangesUnsupportedElsewhere(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("supported here")
	}
	ip := netip.MustParseAddr("192.0.2.1")
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for name, err := range map[string]error{
		"PinAsRoot":      PinAsRoot(ip, mac),
		"UnpinAsRoot":    UnpinAsRoot(ip),
		"AnnounceAsRoot": AnnounceAsRoot(ip),
	} {
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := ProbeAsRoot(ip, time.Millisecond); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Probe: %v", err)
	}
}

// An address that is not a neighbour does not resolve; Resolve gives up at
// its deadline, as any user.
func TestResolveGivesUp(t *testing.T) {
	if _, err := Table(); err != nil {
		t.Skip(err)
	}
	start := time.Now()
	n, ok, err := Resolve(netip.MustParseAddr("192.0.2.1"), 200*time.Millisecond) // TEST-NET-1: never on a link
	if ok {
		t.Errorf("TEST-NET-1 resolved: %+v", n)
	}
	if err != nil {
		t.Logf("no route to TEST-NET-1 here: %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %v", took)
	}
	if _, _, err := Resolve(netip.Addr{}, time.Millisecond); !errors.Is(err, errInvalid) {
		t.Errorf("an unset address: %v", err)
	}
}

// The default gateway, if this machine has one in its table, resolves.
func TestResolveANeighbour(t *testing.T) {
	table, err := Table()
	if err != nil {
		t.Skip(err)
	}
	for _, n := range table {
		if n.MAC == nil || !n.Addr.Is4() || !n.State.Usable() {
			continue
		}
		got, ok, err := Resolve(n.Addr, 2*time.Second)
		if err != nil || !ok || got.MAC.String() != n.MAC.String() {
			t.Errorf("Resolve(%v) = %+v %v %v, want %v", n.Addr, got, ok, err, n.MAC)
		}
		return
	}
	t.Skip("no resolved IPv4 neighbour to try")
}
