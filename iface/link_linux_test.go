//go:build linux

package iface

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/dmartsapp/go-net/iface/internal/testns"
)

func TestRootDummyUpDownAndDelete(t *testing.T) {
	testns.Enter(t)
	if err := AddDummyAsRoot("gonet0", NoARP); err != nil {
		t.Fatal(err)
	}
	if err := AddDummyAsRoot("gonet0"); !errors.Is(err, syscall.EEXIST) {
		t.Errorf("the same name again: %v, want EEXIST", err)
	}
	l, err := ByName("gonet0")
	if err != nil || l.Kind != "dummy" || l.Flags&net.FlagUp == 0 {
		t.Fatalf("%+v %v", l, err)
	}
	ifc, _ := net.InterfaceByName("gonet0")
	if ifc.Flags&net.FlagUp == 0 {
		t.Error("not up")
	}
	if err := SetUpAsRoot(l.Index, false); err != nil {
		t.Fatal(err)
	}
	if l, _ := ByName("gonet0"); l.Flags&net.FlagUp != 0 {
		t.Error("still up")
	}
	if err := AddDummyAsRoot("gonetd", Down); err != nil {
		t.Fatal(err)
	}
	if l, _ := ByName("gonetd"); l.Flags&net.FlagUp != 0 {
		t.Error("created up although Down")
	}
	if err := DeleteAsRoot(l.Index); err != nil {
		t.Fatal(err)
	}
	if _, err := ByName("gonet0"); !errors.Is(err, syscall.ENODEV) {
		t.Errorf("deleted, still there: %v", err)
	}
}

func TestRootIPIPTunnels(t *testing.T) {
	testns.Enter(t)
	if err := AddIPIPExternalAsRoot("gonett"); err != nil {
		t.Fatal(err)
	}
	if l, err := ByName("gonett"); err != nil || l.Kind != "ipip" || l.Flags&net.FlagUp == 0 {
		t.Errorf("external tunnel %+v %v", l, err)
	}
	if err := AddIPIPAsRoot("gonetp", IPIP{Local: netip.MustParseAddr("198.18.0.1"), Remote: netip.MustParseAddr("198.18.0.2"), TTL: 64}); err != nil {
		t.Fatal(err)
	}
	if l, err := ByName("gonetp"); err != nil || l.Kind != "ipip" {
		t.Errorf("point-to-point tunnel %+v %v", l, err)
	}
	if err := AddIPIPAsRoot("gonet6", IPIP{Remote: netip.MustParseAddr("2001:db8::1")}); err == nil {
		t.Error("an IPv6 end")
	}
}

func TestRootVethMTUAndHardwareAddr(t *testing.T) {
	testns.Enter(t)
	if err := AddVethAsRoot("gonetva", "gonetvb"); err != nil {
		t.Fatal(err)
	}
	a, err := ByName("gonetva")
	if err != nil || a.Kind != "veth" || a.Flags&net.FlagUp == 0 {
		t.Fatalf("veth %+v %v", a, err)
	}
	b, err := ByName("gonetvb")
	if err != nil || b.Kind != "veth" || b.Flags&net.FlagUp == 0 {
		t.Fatalf("peer %+v %v", b, err)
	}
	if err := SetMTUAsRoot(a.Index, 1400); err != nil {
		t.Fatal(err)
	}
	if err := SetMTUAsRoot(a.Index, 1); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("an MTU of 1: %v, want EINVAL", err)
	}
	mac, _ := net.ParseMAC("52:54:00:12:34:56")
	if err := SetHardwareAddrAsRoot(a.Index, mac); err != nil {
		t.Fatal(err)
	}
	if a, _ := ByName("gonetva"); a.MTU != 1400 || a.HardwareAddr.String() != mac.String() {
		t.Errorf("after setting: %+v", a)
	}
	// Removing one end removes the pair.
	if err := DeleteAsRoot(a.Index); err != nil {
		t.Fatal(err)
	}
	if _, err := ByName("gonetvb"); !errors.Is(err, syscall.ENODEV) {
		t.Errorf("the peer outlived its pair: %v", err)
	}
	if err := AddVethAsRoot("gonetna", "gonetnb", NoARP, Down); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"gonetna", "gonetnb"} {
		ifc, _ := net.InterfaceByName(n)
		if l, _ := ByName(n); l.Flags&net.FlagUp != 0 || ifc == nil {
			t.Errorf("%s: %+v, want down", n, l)
		}
	}
}
