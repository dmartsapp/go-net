package iface

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/dmartsapp/go-net/addr"
)

// List and ByName work everywhere and agree with the standard library.
func TestListAgreesWithTheStandardLibrary(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	std, _ := net.Interfaces()
	if len(list) != len(std) {
		t.Errorf("%d links, the standard library sees %d", len(list), len(std))
	}
	for _, i := range std {
		l, err := ByName(i.Name)
		if err != nil || l.Index != i.Index || l.Flags&net.FlagUp != i.Flags&net.FlagUp {
			t.Errorf("%s: %+v %v", i.Name, l, err)
		}
	}
}

// Each link's Addrs are the addresses the standard library sees on that
// interface, with their network lengths, no more and no fewer.
func TestListAddrsAgreeWithTheStandardLibrary(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	ifcs, _ := net.Interfaces()
	std := map[string][]netip.Prefix{}
	for _, i := range ifcs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				ip, _ := netip.AddrFromSlice(n.IP)
				bits, _ := n.Mask.Size()
				std[i.Name] = append(std[i.Name], netip.PrefixFrom(ip.Unmap(), bits))
			}
		}
	}
	sorted := func(ps []netip.Prefix) []netip.Prefix {
		ps = slices.Clone(ps)
		slices.SortFunc(ps, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		return ps
	}
	seen := 0
	for _, l := range list {
		var got []netip.Prefix
		for _, a := range l.Addrs {
			if a.Index != l.Index {
				t.Errorf("%s (index %d) holds %v of index %d", l.Name, l.Index, a.Prefix, a.Index)
			}
			got = append(got, a.Prefix)
		}
		seen += len(got)
		if !slices.Equal(sorted(got), sorted(std[l.Name])) {
			t.Errorf("%s: %v, the standard library sees %v", l.Name, got, std[l.Name])
		}
		if b, err := ByName(l.Name); err != nil || !slices.Equal(sorted(got), sorted(prefixes(b.Addrs))) {
			t.Errorf("ByName(%s): %v %v, List: %v", l.Name, b.Addrs, err, got)
		}
	}
	want := 0
	for _, ps := range std {
		want += len(ps)
	}
	if seen != want {
		t.Errorf("%d addresses in all, the standard library sees %d", seen, want)
	}
}

func prefixes(as []addr.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range as {
		out = append(out, a.Prefix)
	}
	return out
}

func BenchmarkList(b *testing.B) {
	for b.Loop() {
		if _, err := List(); err != nil {
			b.Fatal(err)
		}
	}
}
