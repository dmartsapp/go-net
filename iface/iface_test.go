package iface

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// fakeTable replaces the system's interface table for one test.
func fakeTable(t *testing.T, table map[string][]string) {
	t.Helper()
	origList, origAddrs := interfaces, addrsOf
	t.Cleanup(func() { interfaces, addrsOf = origList, origAddrs })
	var list []net.Interface
	for name := range table {
		list = append(list, net.Interface{Name: name, Index: len(list) + 1})
	}
	interfaces = func() ([]net.Interface, error) { return list, nil }
	addrsOf = func(ifc net.Interface) ([]net.Addr, error) {
		var out []net.Addr
		for _, cidr := range table[ifc.Name] {
			ip, ipnet, err := net.ParseCIDR(cidr)
			if err != nil {
				t.Fatal(err)
			}
			ipnet.IP = ip
			out = append(out, ipnet)
		}
		return out, nil
	}
}

func TestFind(t *testing.T) {
	fakeTable(t, map[string][]string{
		"en0":    {"192.168.1.20/24", "fe80::1/64", "2001:db8::20/64"},
		"net0":   {"10.0.0.5/8"},
		"net0:1": {"2001:db8::5/64"},
		"down0":  nil,
	})

	ifc, err := Find("EN0")
	if err != nil || ifc.Name != "en0" || len(ifc.Addrs) != 3 {
		t.Fatalf("Find(EN0) = %v, %v", ifc, err)
	}
	if ifc.Addrs[1] != netip.MustParseAddr("fe80::1%en0") {
		t.Errorf("link-local address %v has no zone", ifc.Addrs[1])
	}

	ifc, err = Find("net0")
	if err != nil || len(ifc.Addrs) != 2 {
		t.Errorf("net0 with its logical net0:1: %v, %v", ifc, err)
	}

	ifc, err = Find("2001:db8::20")
	if err != nil || len(ifc.Addrs) != 1 || ifc.Name != "2001:db8::20" {
		t.Errorf("by address: %v, %v", ifc, err)
	}

	if _, err := Find("192.0.2.99"); err == nil || !strings.Contains(err.Error(), "no address 192.0.2.99") {
		t.Errorf("an address this machine lacks: %v", err)
	}
	if _, err := Find("down0"); err == nil || !strings.Contains(err.Error(), "no address to send from") {
		t.Errorf("an interface without addresses: %v", err)
	}
	var notFound *NotFoundError
	if _, err := Find("wlan\x1b9"); !errors.As(err, &notFound) || !strings.Contains(err.Error(), `wlan\x1b9`) || len(notFound.Available) != 4 {
		t.Errorf("an unknown name: %v", err)
	}
}

func addrs(list ...string) *Interface {
	ifc := &Interface{Name: "test0"}
	for _, a := range list {
		ifc.Addrs = append(ifc.Addrs, netip.MustParseAddr(a))
	}
	return ifc
}

func TestSourceFor(t *testing.T) {
	p := addrs("192.168.1.20", "fe80::1%en0", "2001:db8::20")
	for _, c := range []struct{ dst, want string }{
		{"198.51.100.1", "192.168.1.20"},
		{"::ffff:198.51.100.1", "192.168.1.20"},
		{"2001:db8:1::1", "2001:db8::20"},
		{"fe80::99", "fe80::1%en0"},
	} {
		if got, err := p.SourceFor(netip.MustParseAddr(c.dst)); err != nil || got != netip.MustParseAddr(c.want) {
			t.Errorf("For(%s) = %v, %v; want %s", c.dst, got, err, c.want)
		}
	}

	onlyLinkLocal := addrs("fe80::1%en0")
	if got, err := onlyLinkLocal.SourceFor(netip.MustParseAddr("2001:db8::1")); err != nil || got != netip.MustParseAddr("fe80::1%en0") {
		t.Errorf("no global address: For = %v, %v; want the link-local one", got, err)
	}
	if _, err := addrs("192.168.1.20").SourceFor(netip.MustParseAddr("2001:db8::1")); err == nil || !strings.Contains(err.Error(), "no IPv6 address") {
		t.Errorf("no address of the family: %v", err)
	}
	if _, err := p.SourceFor(netip.Addr{}); err == nil {
		t.Error("the zero address was accepted")
	}
}

func TestLoopbackForReal(t *testing.T) {
	list, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, ifc := range list {
		if ifc.Flags&net.FlagLoopback == 0 {
			continue
		}
		found, err := Find(ifc.Name)
		if err != nil {
			t.Fatalf("Find(%q): %v", ifc.Name, err)
		}
		if a, err := found.SourceFor(netip.MustParseAddr("127.0.0.1")); err == nil && !a.IsLoopback() {
			t.Errorf("loopback interface gave %s", a)
		}
		return
	}
	t.Skip("no loopback interface")
}
