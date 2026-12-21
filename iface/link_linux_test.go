//go:build linux

package iface

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/dmartsapp/go-net/addr"
	"github.com/dmartsapp/go-net/iface/internal/testns"
)

func TestRootDummyUpDownAndDelete(t *testing.T) {
	testns.Enter(t)
	l, err := AddDummyAsRoot("gonet0", NoARP)
	if err != nil {
		t.Fatal(err)
	}
	if l.Name != "gonet0" || l.Kind != "dummy" || l.Index <= 0 || l.Flags&net.FlagUp == 0 {
		t.Fatalf("returned %+v", l)
	}
	if _, err := AddDummyAsRoot("gonet0"); !errors.Is(err, syscall.EEXIST) {
		t.Errorf("the same name again: %v, want EEXIST", err)
	}
	ifc, _ := net.InterfaceByName("gonet0")
	if ifc.Index != l.Index || ifc.Flags&net.FlagUp == 0 {
		t.Errorf("the system's view %+v", ifc)
	}
	if err := SetUpAsRoot("gonet0", false); err != nil {
		t.Fatal(err)
	}
	if l, _ := ByName("gonet0"); l.Flags&net.FlagUp != 0 {
		t.Error("still up")
	}
	if l, err := AddDummyAsRoot("gonetd", Down); err != nil || l.Flags&net.FlagUp != 0 {
		t.Errorf("created %+v %v, want down", l, err)
	}
	if err := DeleteAsRoot("gonet0"); err != nil {
		t.Fatal(err)
	}
	if _, err := ByName("gonet0"); !errors.Is(err, syscall.ENODEV) {
		t.Errorf("deleted, still there: %v", err)
	}
	if err := DeleteAsRoot("gonet0"); err == nil {
		t.Error("deleted twice")
	}
}

func TestRootIndexOrTheNextFreeOne(t *testing.T) {
	testns.Enter(t)
	l, err := AddDummyAsRoot("gonetx", Index(4242))
	if err != nil {
		t.Fatal(err)
	}
	if l.Index != 4242 {
		t.Errorf("asked for 4242, got %d", l.Index)
	}
	if _, err := AddDummyAsRoot("gonety", Index(4242)); !errors.Is(err, syscall.EEXIST) && !errors.Is(err, syscall.EBUSY) {
		t.Errorf("a taken index: %v, want EEXIST or EBUSY", err)
	}
	next, err := AddDummyAsRoot("gonetz")
	if err != nil {
		t.Fatal(err)
	}
	if next.Index <= 0 || next.Index == 4242 {
		t.Errorf("the next free index: %d", next.Index)
	}
	if _, err := AddDummyAsRoot("goneti", Index(-1)); err == nil {
		t.Error("a negative index")
	}
	a, err := AddVethAsRoot("gonetq", Index(5000), PeerIndex(5001))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ByName("gonetqp")
	if a.Index != 5000 || b.Index != 5001 {
		t.Errorf("veth %d and peer %d, want 5000 and 5001", a.Index, b.Index)
	}
}

func TestRootIPIPTunnels(t *testing.T) {
	testns.Enter(t)
	if l, err := AddIPIPExternalAsRoot("gonett"); err != nil || l.Kind != "ipip" || l.Flags&net.FlagUp == 0 {
		t.Errorf("external tunnel %+v %v", l, err)
	}
	if l, err := AddIPIPAsRoot("gonetp", netip.MustParseAddr("198.18.0.2"), LocalEnd(netip.MustParseAddr("198.18.0.1")), TTL(64)); err != nil || l.Kind != "ipip" {
		t.Errorf("point-to-point tunnel %+v %v", l, err)
	}
	if l, err := AddIPIPAsRoot("gonetr", netip.MustParseAddr("198.18.0.3")); err != nil || l.Kind != "ipip" {
		t.Errorf("a tunnel given only its far end %+v %v", l, err)
	}
	if _, err := AddIPIPAsRoot("gonet6", netip.MustParseAddr("2001:db8::1")); err == nil {
		t.Error("an IPv6 end")
	}
}

func TestRootWireGuard(t *testing.T) {
	testns.Enter(t)
	l, err := AddWireGuardAsRoot("gonetw", Down)
	if errors.Is(err, syscall.EOPNOTSUPP) {
		t.Skip("no wireguard module")
	}
	if err != nil || l.Kind != "wireguard" || l.Flags&net.FlagUp != 0 {
		t.Fatalf("%+v %v", l, err)
	}
	if err := DeleteAsRoot("gonetw"); err != nil {
		t.Error(err)
	}
}

func TestRootVethMTUAndHardwareAddr(t *testing.T) {
	testns.Enter(t)
	a, err := AddVethAsRoot("gonetva", Peer("gonetvb"))
	if err != nil || a.Kind != "veth" || a.Flags&net.FlagUp == 0 {
		t.Fatalf("veth %+v %v", a, err)
	}
	b, err := ByName("gonetvb")
	if err != nil || b.Kind != "veth" || b.Flags&net.FlagUp == 0 {
		t.Fatalf("peer %+v %v", b, err)
	}
	if err := SetMTUAsRoot("gonetva", 1400); err != nil {
		t.Fatal(err)
	}
	if err := SetMTUAsRoot("gonetva", 1); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("an MTU of 1: %v, want EINVAL", err)
	}
	mac, _ := net.ParseMAC("52:54:00:12:34:56")
	if err := SetHardwareAddrAsRoot("gonetva", mac); err != nil {
		t.Fatal(err)
	}
	if a, _ := ByName("gonetva"); a.MTU != 1400 || a.HardwareAddr.String() != mac.String() {
		t.Errorf("after setting: %+v", a)
	}
	// Removing one end removes the pair.
	if err := DeleteAsRoot("gonetva"); err != nil {
		t.Fatal(err)
	}
	if _, err := ByName("gonetvb"); !errors.Is(err, syscall.ENODEV) {
		t.Errorf("the peer outlived its pair: %v", err)
	}
	// No peer named: name + "p".
	if _, err := AddVethAsRoot("gonetna", NoARP, Down); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"gonetna", "gonetnap"} {
		ifc, _ := net.InterfaceByName(n)
		if l, _ := ByName(n); l.Flags&net.FlagUp != 0 || ifc == nil {
			t.Errorf("%s: %+v, want down", n, l)
		}
	}
}

// overInt32 is one more than an int32 holds: a variable, so the tests still
// build where int is 32 bits (there it wraps, and is refused all the same).
var overInt32 = int64(math.MaxInt32) + 1

func TestMTUOutOfRangeIsEINVALBeforeAnythingIsSent(t *testing.T) {
	for _, mtu := range []int{-1, int(overInt32)} {
		if err := SetMTUAsRoot("no-such-if0", mtu); !errors.Is(err, syscall.EINVAL) {
			t.Errorf("MTU %d: %v", mtu, err)
		}
	}
}

func TestIndexOutOfRangeIsRefusedBeforeAnythingIsSent(t *testing.T) {
	for _, c := range []create{{index: -1}, {peerIndex: -1}, {index: int(overInt32)}, {peerIndex: int(overInt32)}} {
		if _, err := add("no-such-if0", c, nil); !errors.Is(err, errIndex) {
			t.Errorf("index %d, peer index %d: %v", c.index, c.peerIndex, err)
		}
	}
}

// A down interface with no address is listed, with no Addrs; the addresses
// put on an interface come back on it, with their lengths and, for IPv4, the
// label.
func TestRootListAddrs(t *testing.T) {
	testns.Enter(t)
	if _, err := AddDummyAsRoot("gonetd", Down); err != nil {
		t.Fatal(err)
	}
	if _, err := AddDummyAsRoot("gonet0"); err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24"), netip.MustParsePrefix("198.51.100.1/32")}
	if testns.IPv6() {
		want = append(want, netip.MustParsePrefix("2001:db8::10/64"))
	}
	for _, p := range want {
		opts := []addr.Option{addr.On("gonet0")}
		if p.Addr().Is6() {
			opts = append(opts, addr.NoDAD)
		}
		if err := addr.AddAsRoot(p, opts...); err != nil {
			t.Fatal(p, err)
		}
	}
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	var down, up *Link
	for i := range list {
		switch list[i].Name {
		case "gonetd":
			down = &list[i]
		case "gonet0":
			up = &list[i]
		}
	}
	if down == nil || down.Flags&net.FlagUp != 0 || len(down.Addrs) != 0 {
		t.Errorf("the down one: %+v", down)
	}
	if up == nil {
		t.Fatal("gonet0 not listed")
	}
	got := map[netip.Prefix]addr.Addr{}
	for _, a := range up.Addrs {
		got[a.Prefix] = a
	}
	for _, p := range want {
		a, ok := got[p]
		if !ok {
			t.Errorf("%v missing from %+v", p, up.Addrs)
			continue
		}
		if a.Index != up.Index || a.Interface != "gonet0" || (p.Addr().Is4() && a.Label != "gonet0") {
			t.Errorf("%v: %+v", p, a)
		}
	}
	if l, err := ByName("gonet0"); err != nil || len(l.Addrs) != len(up.Addrs) {
		t.Errorf("ByName: %+v %v, List had %d addresses", l, err, len(up.Addrs))
	}
}

// With no Wi-Fi radio, an interface backed by a device whose link
// type is Ethernet (/sys/class/net/<name>/type 1) is "ethernet".
func TestPhysicalEthernet(t *testing.T) {
	if wifiRadio() != 0 {
		t.Skip("this machine has a Wi-Fi radio: physical interfaces are \"\"")
	}
	links, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		typ, err := os.ReadFile("/sys/class/net/" + l.Name + "/type")
		if err != nil || strings.TrimSpace(string(typ)) != "1" {
			continue
		}
		if _, err := os.Stat("/sys/class/net/" + l.Name + "/device"); err != nil {
			continue
		}
		if l.Kind != "ethernet" {
			t.Errorf("%s: kind %q, want ethernet", l.Name, l.Kind)
		}
	}
}

// In a namespace of its own: the loopback, and interfaces made here, by the
// driver that made them.
func TestRootKinds(t *testing.T) {
	testns.Enter(t)
	if _, err := AddDummyAsRoot("gonet0"); err != nil {
		t.Fatal(err)
	}
	if _, err := AddVethAsRoot("gonetv", Peer("gonetp")); err != nil {
		t.Fatal(err)
	}
	links, err := List()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"lo": "loopback", "gonet0": "dummy", "gonetv": "veth", "gonetp": "veth"}
	for _, l := range links {
		if w, ok := want[l.Name]; ok {
			if l.Kind != w {
				t.Errorf("%s: %q, want %q", l.Name, l.Kind, w)
			}
			delete(want, l.Name)
		}
	}
	if len(want) != 0 {
		t.Errorf("not listed: %v", want)
	}
}
