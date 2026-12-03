package source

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

func TestInterface(t *testing.T) {
	fakeTable(t, map[string][]string{
		"en0":    {"192.168.1.20/24", "fe80::1/64", "2001:db8::20/64"},
		"net0":   {"10.0.0.5/8"},
		"net0:1": {"2001:db8::5/64"},
		"down0":  nil,
	})

	p, err := Interface("EN0")
	if err != nil || p.Name() != "en0" || len(p.Addrs()) != 3 {
		t.Fatalf("Interface(EN0) = %v, %v", p, err)
	}
	if p.Addrs()[1] != netip.MustParseAddr("fe80::1%en0") {
		t.Errorf("link-local address %v has no zone", p.Addrs()[1])
	}

	p, err = Interface("net0")
	if err != nil || len(p.Addrs()) != 2 {
		t.Errorf("net0 with its logical net0:1: %v, %v", p, err)
	}

	p, err = Interface("2001:db8::20")
	if err != nil || len(p.Addrs()) != 1 || p.Name() != "2001:db8::20" {
		t.Errorf("by address: %v, %v", p, err)
	}

	if _, err := Interface("192.0.2.99"); err == nil || !strings.Contains(err.Error(), "no address 192.0.2.99") {
		t.Errorf("an address this machine lacks: %v", err)
	}
	if _, err := Interface("down0"); err == nil || !strings.Contains(err.Error(), "no address to send from") {
		t.Errorf("an interface without addresses: %v", err)
	}
	var noIfc *NoInterfaceError
	if _, err := Interface("wlan\x1b9"); !errors.As(err, &noIfc) || !strings.Contains(err.Error(), `wlan\x1b9`) || len(noIfc.Available) != 4 {
		t.Errorf("an unknown name: %v", err)
	}
}

func TestFor(t *testing.T) {
	p := Addrs(netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("fe80::1%en0"), netip.MustParseAddr("2001:db8::20"))
	for _, c := range []struct{ dst, want string }{
		{"198.51.100.1", "192.168.1.20"},
		{"::ffff:198.51.100.1", "192.168.1.20"},
		{"2001:db8:1::1", "2001:db8::20"},
		{"fe80::99", "fe80::1%en0"},
	} {
		if got, err := p.For(netip.MustParseAddr(c.dst)); err != nil || got != netip.MustParseAddr(c.want) {
			t.Errorf("For(%s) = %v, %v; want %s", c.dst, got, err, c.want)
		}
	}

	onlyLinkLocal := Addrs(netip.MustParseAddr("fe80::1%en0"))
	if got, err := onlyLinkLocal.For(netip.MustParseAddr("2001:db8::1")); err != nil || got != netip.MustParseAddr("fe80::1%en0") {
		t.Errorf("no global address: For = %v, %v; want the link-local one", got, err)
	}
	if _, err := Addrs(netip.MustParseAddr("192.168.1.20")).For(netip.MustParseAddr("2001:db8::1")); err == nil || !strings.Contains(err.Error(), "no IPv6 address") {
		t.Errorf("no address of the family: %v", err)
	}
	if _, err := p.For(netip.Addr{}); err == nil {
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
		p, err := Interface(ifc.Name)
		if err != nil {
			t.Fatalf("Interface(%q): %v", ifc.Name, err)
		}
		if a, err := p.For(netip.MustParseAddr("127.0.0.1")); err == nil && !a.IsLoopback() {
			t.Errorf("loopback interface gave %s", a)
		}
		return
	}
	t.Skip("no loopback interface")
}
