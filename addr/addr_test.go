package addr

import (
	"errors"
	"net/netip"
	"testing"
)

// List works everywhere: every system has addresses.
func TestList(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Error("no addresses at all")
	}
	for _, a := range list {
		if !a.Prefix.IsValid() || a.Index == 0 {
			t.Errorf("%+v", a)
		}
	}
}

func TestPick(t *testing.T) {
	list := []Addr{
		{Index: 1, Interface: "lo", Prefix: netip.MustParsePrefix("127.0.0.1/8")},
		{Index: 2, Interface: "eth0", Prefix: netip.MustParsePrefix("10.0.0.5/24")},
		{Index: 3, Interface: "eth1", Prefix: netip.MustParsePrefix("10.0.0.0/16")},
		{Index: 4, Interface: "vip0", Prefix: netip.MustParsePrefix("192.0.2.10/32")},
		{Index: 5, Interface: "eth2", Prefix: netip.MustParsePrefix("172.16.0.1/24")},
		{Index: 6, Interface: "eth3", Prefix: netip.MustParsePrefix("172.16.0.2/24")},
	}
	byName := func(name string) (int, error) {
		for _, a := range list {
			if a.Interface == name {
				return a.Index, nil
			}
		}
		return 0, errors.New("no such interface")
	}
	for _, c := range []struct {
		a, on string
		want  int // 0: an error
	}{
		{"10.0.0.9", "", 2},        // the longest network wins
		{"10.0.9.9", "", 3},        // only eth1's /16 holds it
		{"192.0.2.10", "", 4},      // the interface that has it already
		{"192.0.2.11", "", 0},      // a /32 is no network
		{"172.16.0.9", "", 0},      // two interfaces on the network
		{"172.16.0.9", "eth3", 6},  // named
		{"8.8.8.8", "vip0", 4},     // named, on no network
		{"fe80::1%eth0", "", 2},    // the zone names it
		{"8.8.8.8", "nonesuch", 0}, // named, not there
		{"::ffff:10.0.0.9", "", 2}, // a mapped address is its IPv4 one
	} {
		got, err := pick(list, netip.MustParseAddr(c.a), c.on, byName)
		if c.want == 0 && err == nil {
			t.Errorf("%s on %q: %d, want an error", c.a, c.on, got)
		}
		if c.want != 0 && (err != nil || got != c.want) {
			t.Errorf("%s on %q: %d %v, want %d", c.a, c.on, got, err, c.want)
		}
	}
	if x, err := held(list, netip.MustParseAddr("10.0.0.5"), ""); err != nil || x.Index != 2 || x.Prefix.Bits() != 24 {
		t.Errorf("held: %+v %v", x, err)
	}
	if _, err := held(list, netip.MustParseAddr("10.0.0.6"), ""); !errors.Is(err, errNotHere) {
		t.Errorf("held, not there: %v", err)
	}
	if _, err := held(list, netip.MustParseAddr("10.0.0.5"), "eth1"); err == nil {
		t.Error("held on the wrong interface")
	}
}

func TestLabelOn(t *testing.T) {
	for in, want := range map[string]string{"": "", "vip": "eth0:vip", "eth0:x": "eth0:x"} {
		if got := options([]Option{Label(in)}).labelOn("eth0"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
