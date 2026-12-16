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
	if err := AddAsRoot(v4); err == nil {
		t.Error("a /32 on no interface's network, no interface named")
	}
	if err := AddAsRoot(v4, On("gonet0"), Label("vip"), Proto(116)); err != nil {
		t.Fatal(err)
	}
	// It is on gonet0 now: the same address again finds gonet0 by itself.
	if err := AddAsRoot(v4); !errors.Is(err, syscall.EEXIST) {
		t.Errorf("adding it again: %v, want EEXIST", err)
	}
	a, ok := find(t, ifc.Index, v4)
	if !ok || a.Label != "gonet0:vip" || a.Interface != "gonet0" || (a.HasProto && a.Proto != 116) || a.Lifetime != 0 {
		t.Errorf("%+v %v", a, ok)
	}
	// An address on gonet0's network goes on gonet0 with no interface named.
	if err := AddAsRoot(netip.MustParsePrefix("198.18.7.1/24"), On("gonet0")); err != nil {
		t.Fatal(err)
	}
	near := netip.MustParsePrefix("198.18.7.2/24")
	if err := AddAsRoot(near); err != nil {
		t.Fatalf("an address on gonet0's network: %v", err)
	}
	if _, ok := find(t, ifc.Index, near); !ok {
		t.Error("not on gonet0")
	}
	added := []netip.Prefix{v4, near}
	if testns.IPv6() {
		v6 := netip.MustParsePrefix("2001:db8::20/128")
		if err := AddAsRoot(v6, On("gonet0"), NoDAD); err != nil {
			t.Fatal(err)
		}
		if a, ok := find(t, ifc.Index, v6); !ok || a.Flags&FlagNoDAD == 0 {
			t.Errorf("v6 %+v %v", a, ok)
		}
		added = append(added, v6)
	} else {
		t.Log("this kernel has no IPv6: IPv4 only")
	}
	// Deleting needs the address only: its interface and length are found.
	for _, p := range added {
		if err := DeleteAsRoot(p.Addr()); err != nil {
			t.Fatal(err)
		}
		if _, ok := find(t, ifc.Index, p); ok {
			t.Errorf("%s is still there", p)
		}
	}
	if err := DeleteAsRoot(v4.Addr()); !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Errorf("deleting it again: %v, want EADDRNOTAVAIL", err)
	}
}

// A leased address has its lifetime, a put renews it, and the kernel removes
// it by itself once it lapses.
func TestRootALeasedAddressLapses(t *testing.T) {
	testns.Enter(t)
	ifc := testns.Dummy(t, "gonetl", true)
	vip := netip.MustParsePrefix("198.18.0.30/32")
	if err := PutAsRoot(vip, 2*time.Second, On("gonetl"), Proto(116)); err != nil {
		t.Fatal(err)
	}
	if a, ok := find(t, ifc.Index, vip); !ok || a.Lifetime <= 0 || a.Lifetime > 2*time.Second {
		t.Fatalf("a leased address: %+v %v", a, ok)
	}
	time.Sleep(1500 * time.Millisecond)
	// Renewing needs no interface: the address is on it.
	if err := PutAsRoot(vip, 2*time.Second, Proto(116)); err != nil {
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
	var ps []netip.Prefix
	for i := range 100 {
		ps = append(ps, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, 20, byte(i)}), 32))
	}
	failed, err := PutAllAsRoot(ps, 30*time.Second, On("gonetm"), Proto(116))
	if err != nil || len(failed) != 0 {
		t.Fatal(failed, err)
	}
	// On an interface that is not there, every one fails, and says so.
	failed, err = PutAllAsRoot(ps[:3], 30*time.Second, On("gonet-none"))
	if err != nil || len(failed) != 3 {
		t.Errorf("on no interface: %v %v", failed, err)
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
	// Renewed with no interface named: each is found where it is.
	if failed, err := PutAllAsRoot(ps, 30*time.Second); err != nil || len(failed) != 0 {
		t.Errorf("renewing: %v %v", failed, err)
	}
}

func TestShortLeaseRefused(t *testing.T) {
	if err := PutAsRoot(netip.MustParsePrefix("198.18.0.1/32"), 500*time.Millisecond); err == nil {
		t.Error("a lease under a second")
	}
}

func TestLongLeaseRefused(t *testing.T) {
	long := (maxLease + 1) * time.Second
	if err := PutAsRoot(netip.MustParsePrefix("198.18.0.1/32"), long); !errors.Is(err, errLongLease) {
		t.Errorf("a lease of 4294967295 seconds: %v", err)
	}
	if _, err := PutAllAsRoot([]netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}, long); !errors.Is(err, errLongLease) {
		t.Errorf("many: a lease of 4294967295 seconds: %v", err)
	}
}
