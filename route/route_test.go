package route

import (
	"errors"
	"net/netip"
	"runtime"
	"testing"
)

func rt(prefix, gateway, iface string, metric int, scoped bool) Route {
	r := Route{Prefix: netip.MustParsePrefix(prefix), Interface: iface, Metric: metric, HasMetric: metric >= 0, Scoped: scoped}
	if gateway != "" {
		r.Gateway = netip.MustParseAddr(gateway)
	}
	return r
}

func table() []Route {
	return []Route{
		rt("192.168.1.0/24", "", "en0", 100, false),
		rt("fe80::/64", "", "en0", -1, false),
		rt("0.0.0.0/0", "", "utun4", -1, true),
		rt("::/0", "fe80::1%en0", "en0", -1, false),
		rt("10.8.0.0/16", "192.168.1.1", "en0", 50, false),
		rt("0.0.0.0/0", "192.168.1.254", "en0", 100, false),
		rt("172.16.0.0/12", "10.9.0.1", "wg0", 10, false),
		{Prefix: netip.MustParsePrefix("10.66.0.0/16"), Reject: true},
	}
}

func TestDefault(t *testing.T) {
	if !rt("0.0.0.0/0", "", "", 0, false).Default() || !rt("::/0", "", "", 0, false).Default() || rt("10.0.0.0/8", "", "", 0, false).Default() {
		t.Error("Default is wrong")
	}
}

func TestMatch(t *testing.T) {
	rs := table()
	for _, c := range []struct{ dst, iface, want string }{
		{"8.8.8.8", "", "0.0.0.0/0 192.168.1.254 en0"},
		{"192.168.1.7", "", "192.168.1.0/24 invalid IP en0"},
		{"10.8.3.4", "", "10.8.0.0/16 192.168.1.1 en0"},
		{"::ffff:10.8.3.4", "", "10.8.0.0/16 192.168.1.1 en0"}, // mapped addresses are unmapped
		{"2001:db8::1", "", "::/0 fe80::1%en0 en0"},
		{"fe80::9%en0", "", "fe80::/64 invalid IP en0"}, // the zone does not stop a match
		{"8.8.8.8", "utun4", "0.0.0.0/0 invalid IP utun4"},
		{"10.66.1.1", "", "10.66.0.0/16 invalid IP "},
		{"172.20.0.1", "en0", "0.0.0.0/0 192.168.1.254 en0"}, // a route on another interface is never taken
		{"8.8.8.8", "eth9", ""},
	} {
		r, ok := Match(rs, netip.MustParseAddr(c.dst), c.iface)
		got := ""
		if ok {
			got = r.Prefix.String() + " " + r.Gateway.String() + " " + r.Interface
		}
		if got != c.want {
			t.Errorf("Match(%s, %q) = %q, want %q", c.dst, c.iface, got, c.want)
		}
	}
}

func TestMatchPrefersUnscopedThenMetric(t *testing.T) {
	rs := []Route{rt("0.0.0.0/0", "10.0.0.2", "en0", 200, false), rt("0.0.0.0/0", "10.0.0.3", "en0", 100, true), rt("0.0.0.0/0", "10.0.0.1", "en0", 100, false)}
	if r, ok := Match(rs, netip.MustParseAddr("8.8.8.8"), "en0"); !ok || r.Gateway.String() != "10.0.0.1" {
		t.Errorf("got %+v", r)
	}
	if _, ok := Match(nil, netip.MustParseAddr("8.8.8.8"), ""); ok {
		t.Error("no routes: no match")
	}
}

func TestGateway(t *testing.T) {
	rs := table()
	for _, c := range []struct {
		iface string
		v6    bool
		want  string
	}{
		{"en0", false, "192.168.1.254"}, // the default route's, though 10.8/16's has the lower metric
		{"en0", true, "fe80::1%en0"},
		{"wg0", false, "10.9.0.1"}, // no default route: the first route with a gateway
		{"utun4", false, ""},       // a default route without a gateway
		{"wg0", true, ""},
		{"", false, ""},
	} {
		gw, ok := Gateway(rs, c.iface, c.v6)
		got := ""
		if ok {
			got = gw.String()
		}
		if got != c.want {
			t.Errorf("Gateway(%q, %v) = %q, want %q", c.iface, c.v6, got, c.want)
		}
	}
	// A lower metric default wins over a higher one.
	two := []Route{rt("0.0.0.0/0", "10.0.0.2", "eth0", 200, false), rt("0.0.0.0/0", "10.0.0.1", "eth0", 100, false)}
	if gw, _ := Gateway(two, "eth0", false); gw.String() != "10.0.0.1" {
		t.Errorf("two defaults: %v", gw)
	}
}

// The live table is readable as any user, and the loopback address goes out
// by a loopback interface.
func TestTable(t *testing.T) {
	rs, err := Table()
	if err != nil {
		t.Skipf("no routing table here: %v", err)
	}
	for _, r := range rs {
		if !r.Prefix.IsValid() || r.Prefix != r.Prefix.Masked() {
			t.Errorf("route with a bad prefix: %+v", r)
		}
		if r.Prefix.Addr() == limitedBroadcast {
			t.Errorf("the limited broadcast route is left out: %+v", r)
		}
	}
	t.Logf("%d routes", len(rs))
}

func TestVia(t *testing.T) {
	iface, src, err := Via(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if !src.IsLoopback() || iface == "" {
		t.Errorf("Via(127.0.0.1) = %q %v", iface, src)
	}
}

func TestChangesUnsupportedElsewhere(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("supported here")
	}
	r := Route{Prefix: netip.MustParsePrefix("10.0.0.0/8")}
	for _, err := range []error{AddAsRoot(r), ReplaceAsRoot(r), DeleteAsRoot(r)} {
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("%v", err)
		}
	}
}
