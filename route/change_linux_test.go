//go:build linux

package route

import (
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"github.com/dmartsapp/go-net/route/internal/testns"
)

func has(t *testing.T, want Route) bool {
	t.Helper()
	rs, err := Table()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Prefix == want.Prefix && r.Gateway.WithZone("") == want.Gateway.WithZone("") && r.Interface == want.Interface &&
			r.Reject == want.Reject && (!want.HasMetric || r.Metric == want.Metric) {
			return true
		}
	}
	return false
}

func TestRootAddReplaceDelete(t *testing.T) {
	testns.Enter(t)
	d := testns.Dummy(t, "gonetr", false)
	testns.Addr(t, d.Index, netip.MustParsePrefix("198.18.3.1/24"))
	v6 := testns.IPv6()
	if v6 {
		testns.Addr(t, d.Index, netip.MustParsePrefix("2001:db8:3::1/64"))
	} else {
		t.Log("this kernel has no IPv6: IPv4 only")
	}
	for _, r := range []Route{
		{Prefix: netip.MustParsePrefix("10.99.0.0/16"), Gateway: netip.MustParseAddr("198.18.3.254"), Interface: "gonetr", Metric: 50, HasMetric: true},
		{Prefix: netip.MustParsePrefix("10.98.0.0/16"), Gateway: netip.MustParseAddr("198.18.3.254")}, // the interface found by the kernel
		{Prefix: netip.MustParsePrefix("10.97.0.0/16"), Interface: "gonetr"},                          // on the link, no gateway
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("198.18.3.254"), Interface: "gonetr"},
		{Prefix: netip.MustParsePrefix("2001:db8:99::/48"), Gateway: netip.MustParseAddr("2001:db8:3::fe"), Interface: "gonetr", Metric: 7, HasMetric: true},
		{Prefix: netip.MustParsePrefix("10.66.0.0/16"), Reject: true},
	} {
		if r.Prefix.Addr().Is6() && !v6 {
			continue
		}
		if err := AddAsRoot(r); err != nil {
			t.Fatalf("AddAsRoot %+v: %v", r, err)
		}
		want := r
		if want.Interface == "" && !want.Reject {
			want.Interface = "gonetr"
		}
		if !has(t, want) {
			t.Errorf("%+v is not in the table", want)
		}
		if err := AddAsRoot(r); !errors.Is(err, syscall.EEXIST) {
			t.Errorf("the same route again: %v, want EEXIST", err)
		}
		if err := DeleteAsRoot(r); err != nil {
			t.Fatalf("DeleteAsRoot %+v: %v", r, err)
		}
		if has(t, want) {
			t.Errorf("%+v is still there", want)
		}
		if err := DeleteAsRoot(r); !errors.Is(err, syscall.ESRCH) {
			t.Errorf("removing it twice: %v, want ESRCH", err)
		}
	}
	// Replace adds, then replaces.
	r := Route{Prefix: netip.MustParsePrefix("10.95.0.0/16"), Gateway: netip.MustParseAddr("198.18.3.253"), Interface: "gonetr"}
	if err := ReplaceAsRoot(r); err != nil || !has(t, r) {
		t.Fatalf("ReplaceAsRoot adds: %v", err)
	}
	r.Gateway = netip.MustParseAddr("198.18.3.252")
	if err := ReplaceAsRoot(r); err != nil || !has(t, r) {
		t.Errorf("ReplaceAsRoot replaces: %v", err)
	}
	// What the kernel would refuse is refused before it is asked.
	for name, bad := range map[string]Route{
		"no prefix":      {Gateway: netip.MustParseAddr("198.18.3.254")},
		"mixed families": {Prefix: netip.MustParsePrefix("10.94.0.0/16"), Gateway: netip.MustParseAddr("2001:db8:3::fe")},
		"no interface":   {Prefix: netip.MustParsePrefix("10.93.0.0/16"), Interface: "gonet-none"},
	} {
		if err := AddAsRoot(bad); err == nil {
			t.Errorf("%s: added", name)
		}
	}
}

func TestMetricOutOfRangeFailsBeforeAnythingIsSent(t *testing.T) {
	for _, m := range []int{-1, 1 << 32} {
		r := Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("198.51.100.1"), Metric: m, HasMetric: true}
		if _, err := rtmsg(r); err == nil {
			t.Errorf("metric %d was sent", m)
		}
	}
}
