//go:build linux

package addr

import (
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/dmartsapp/go-net/addr/internal/testns"
)

// Any user may list the addresses; loopback has 127.0.0.1.
func TestListHasLoopback(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.Prefix.Addr() == netip.MustParseAddr("127.0.0.1") {
			return
		}
	}
	t.Errorf("127.0.0.1 is not among %d addresses", len(list))
}

func find(t *testing.T, index int, p netip.Prefix) (Addr, bool) {
	t.Helper()
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.Index == index && a.Prefix == p {
			return a, true
		}
	}
	return Addr{}, false
}

func TestRootAddAndDelete(t *testing.T) {
	testns.Enter(t)
	ifc := testns.Dummy(t, "gonet0", true)
	v4 := netip.MustParsePrefix("198.18.0.20/32")
	if err := AddAsRoot(ifc.Index, v4, Options{Label: "gonet0:vip", Proto: 116}); err != nil {
		t.Fatal(err)
	}
	if err := AddAsRoot(ifc.Index, v4, Options{}); !errors.Is(err, syscall.EEXIST) {
		t.Errorf("adding it again: %v, want EEXIST", err)
	}
	a, ok := find(t, ifc.Index, v4)
	if !ok || a.Label != "gonet0:vip" || (a.HasProto && a.Proto != 116) || a.Lifetime != 0 {
		t.Errorf("%+v %v", a, ok)
	}
	added := []netip.Prefix{v4}
	if testns.IPv6() {
		v6 := netip.MustParsePrefix("2001:db8::20/128")
		if err := AddAsRoot(ifc.Index, v6, Options{Flags: NoDAD}); err != nil {
			t.Fatal(err)
		}
		if a, ok := find(t, ifc.Index, v6); !ok || a.Flags&NoDAD == 0 {
			t.Errorf("v6 %+v %v", a, ok)
		}
		added = append(added, v6)
	} else {
		t.Log("this kernel has no IPv6: IPv4 only")
	}
	for _, p := range added {
		if err := DeleteAsRoot(ifc.Index, p); err != nil {
			t.Fatal(err)
		}
		if _, ok := find(t, ifc.Index, p); ok {
			t.Errorf("%s is still there", p)
		}
	}
	if err := DeleteAsRoot(ifc.Index, v4); !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Errorf("deleting it again: %v, want EADDRNOTAVAIL", err)
	}
}

// A leased address has its lifetime, a put renews it, and the kernel removes
// it by itself once it lapses.
func TestRootALeasedAddressLapses(t *testing.T) {
	testns.Enter(t)
	ifc := testns.Dummy(t, "gonetl", true)
	vip := netip.MustParsePrefix("198.18.0.30/32")
	if err := PutAsRoot(ifc.Index, vip, Options{Proto: 116}, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if a, ok := find(t, ifc.Index, vip); !ok || a.Lifetime <= 0 || a.Lifetime > 2*time.Second {
		t.Fatalf("a leased address: %+v %v", a, ok)
	}
	time.Sleep(1500 * time.Millisecond)
	if err := PutAsRoot(ifc.Index, vip, Options{Proto: 116}, 2*time.Second); err != nil {
		t.Fatalf("renewing: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, ok := find(t, ifc.Index, vip); !ok {
		t.Fatal("renewed, the address lapsed all the same")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := find(t, ifc.Index, vip); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the kernel did not remove the address when its lease lapsed")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestRootManyLeasesOnOneSocket(t *testing.T) {
	testns.Enter(t)
	ifc := testns.Dummy(t, "gonetm", true)
	var leases []Lease
	for i := range 100 {
		leases = append(leases, Lease{Index: ifc.Index, Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, 20, byte(i)}), 32), Options: Options{Proto: 116}})
	}
	leases = append(leases, Lease{Index: 1 << 20, Prefix: netip.MustParsePrefix("198.18.21.1/32")})
	failed, err := PutAllAsRoot(leases, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(failed) != 1 || failed[netip.MustParseAddr("198.18.21.1")] == nil {
		t.Errorf("failed: %v; want only the address on no interface", failed)
	}
	list, _ := List()
	n := 0
	for _, a := range list {
		if a.Index == ifc.Index && a.Lifetime > 0 && a.Lifetime <= 30*time.Second {
			n++
		}
	}
	if n != 100 {
		t.Errorf("%d leased addresses; want 100", n)
	}
}

func TestShortLeaseRefused(t *testing.T) {
	if err := PutAsRoot(1, netip.MustParsePrefix("198.18.0.1/32"), Options{}, 500*time.Millisecond); err == nil {
		t.Error("a lease under a second")
	}
}
