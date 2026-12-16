//go:build linux

package ipvs

import (
	"errors"
	"math"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dmartsapp/go-net/ipvs/internal/testns"
	"github.com/dmartsapp/go-net/netlink"
)

// What serviceAttrs and destAttrs write, parseService and parseDest read back.
func TestAttrsRoundTrip(t *testing.T) {
	for _, s := range []Service{
		{Addr: netip.MustParseAddr("192.0.2.10"), Protocol: TCP, Port: 80, Scheduler: "wrr"},
		{Addr: netip.MustParseAddr("2001:db8::10"), Protocol: UDP, Port: 53, Scheduler: "sh", Persistence: 300 * time.Second},
	} {
		nested := netlink.ParseAttrs(serviceAttrs(s, true))
		got, ok := parseService(nested[0].Data)
		if !ok || got != s {
			t.Errorf("service %+v, read back %+v %v", s, got, ok)
		}
	}
	if got, _ := parseService(netlink.ParseAttrs(serviceAttrs(Service{Addr: netip.MustParseAddr("192.0.2.1")}, true))[0].Data); got.Scheduler != "wlc" {
		t.Errorf("no scheduler is the kernel's default: %q", got.Scheduler)
	}
	fw := netlink.AppendAttr(nil, svcFwmark, netlink.U32(7))
	if _, ok := parseService(fw); ok {
		t.Error("a firewall-mark service is left out")
	}
	for _, d := range []Dest{
		{Addr: netip.MustParseAddr("10.0.0.21"), Port: 80, Weight: 3, Forward: DirectRoute},
		{Addr: netip.MustParseAddr("10.0.0.22"), Port: 8080, Weight: 1, Forward: Tunnel},
		{Addr: netip.MustParseAddr("2001:db8::22"), Port: 80, Forward: Masquerade},
	} {
		got, ok := parseDest(netlink.ParseAttrs(destAttrs(d))[0].Data, af(d.Addr))
		if !ok || got != d {
			t.Errorf("dest %+v, read back %+v %v", d, got, ok)
		}
	}
	// The counters.
	st := netlink.AppendAttr(nil, statsConns, u64(5))
	st = netlink.AppendAttr(st, statsInPkts, u64(6))
	st = netlink.AppendAttr(st, statsOutPkts, u64(7))
	st = netlink.AppendAttr(st, statsInByte, u64(8))
	st = netlink.AppendAttr(st, statsOutByte, u64(9))
	b := netlink.AppendAttr(nil, destAddr, addr16(netip.MustParseAddr("10.0.0.1")))
	b = netlink.AppendNested(b, destStats64, st)
	b = netlink.AppendAttr(b, destActive, netlink.U32(2))
	b = netlink.AppendAttr(b, destInactive, netlink.U32(3))
	b = netlink.AppendAttr(b, destPersist, netlink.U32(4))
	d, _ := parseDest(b, syscall.AF_INET)
	if d.Stats != (Stats{Conns: 5, Packets: 6, OutPackets: 7, Bytes: 8, OutBytes: 9, Active: 2, Inactive: 3, Persistent: 4}) {
		t.Errorf("stats %+v", d.Stats)
	}
	if err := (&Conn{}).AddDest(Service{}, Dest{Forward: 9}); !errors.Is(err, errMethod) {
		t.Errorf("an unknown method: %v", err)
	}
}

func u64(v uint64) []byte { b := make([]byte, 8); netlink.Native.PutUint64(b, v); return b }

// open enters a namespace of its own and opens IPVS there, or skips.
func open(t *testing.T) *Conn {
	testns.Enter(t)
	c, err := OpenAsRoot()
	if err != nil {
		t.Skip(err)
	}
	// IPVS takes changes only from root of the machine, not root of a user
	// namespace (unshare -r): flushing the new namespace's empty table tells.
	if err := c.Flush(); errors.Is(err, syscall.EPERM) {
		t.Skip("IPVS needs root itself, not root in a user namespace: run as root")
	}
	return c
}

// Only an address and a port: TCP, the kernel's scheduler, and a destination
// on the service's port - at weight 0, as given: it takes no connections
// until raised.
func TestRootDefaults(t *testing.T) {
	c := open(t)
	lab := testns.Dummy(t, "gonetdef", false)
	testns.Addr(t, lab.Index, netip.MustParsePrefix("198.18.9.1/24"))
	s := Service{Addr: netip.MustParseAddr("198.18.9.20"), Port: 443}
	if err := c.AddService(s); err != nil {
		t.Fatal(err)
	}
	if err := c.AddDest(s, Dest{Addr: netip.MustParseAddr("198.18.9.21")}); err != nil {
		t.Fatal(err)
	}
	svcs, err := c.Services()
	if err != nil || len(svcs) != 1 || svcs[0].Protocol != TCP || svcs[0].Scheduler != "wlc" {
		t.Errorf("services %+v %v", svcs, err)
	}
	ds, err := c.Dests(s)
	if err != nil || len(ds) != 1 || ds[0].Port != 443 || ds[0].Weight != 0 || ds[0].Forward != DirectRoute {
		t.Errorf("dests %+v %v", ds, err)
	}
	if err := c.DelService(s); err != nil {
		t.Fatal(err)
	}
}

func TestRootServicesAndDests(t *testing.T) {
	c := open(t)
	// IPVS takes a destination only where the namespace routes to it: a link
	// in the backends' network.
	lab := testns.Dummy(t, "gonetlab", false)
	vips := []string{"198.18.0.20"}
	testns.Addr(t, lab.Index, netip.MustParsePrefix("198.18.0.1/24"))
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil {
		testns.Addr(t, lab.Index, netip.MustParsePrefix("fd74:6c62::1/64"))
		vips = append(vips, "fd74:6c62::20")
	} else {
		t.Log("this kernel has no IPv6: IPv4 only")
	}
	for _, vip := range vips {
		s := Service{Addr: netip.MustParseAddr(vip), Protocol: TCP, Port: 80, Scheduler: "wrr"}
		if err := c.AddService(s); err != nil {
			t.Fatal(err)
		}
		if err := c.AddService(s); !errors.Is(err, syscall.EEXIST) {
			t.Errorf("the same service again: %v, want EEXIST", err)
		}
		backends := []string{"198.18.0.21", "198.18.0.22", "198.18.0.23"}
		if strings.Contains(vip, ":") {
			backends = []string{"fd74:6c62::21", "fd74:6c62::22", "fd74:6c62::23"}
		}
		for i, b := range backends {
			if err := c.AddDest(s, Dest{Addr: netip.MustParseAddr(b), Port: 80, Weight: uint32(i + 1), Forward: Method(i)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.UpdateDest(s, Dest{Addr: netip.MustParseAddr(backends[0]), Port: 80, Weight: 0}); err != nil {
			t.Fatal(err)
		}
		s.Scheduler, s.Persistence = "rr", 120*time.Second
		if err := c.UpdateService(s); err != nil {
			t.Fatal(err)
		}
		svcs, err := c.Services()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, got := range svcs {
			if got == s {
				found = true
			}
		}
		if !found {
			t.Errorf("%+v is not listed: %+v", s, svcs)
		}
		dests, err := c.Dests(s)
		if err != nil {
			t.Fatal(err)
		}
		if len(dests) != 3 {
			t.Fatalf("dests %+v", dests)
		}
		for _, d := range dests {
			i := 0
			for j, b := range backends {
				if d.Addr.String() == b {
					i = j
				}
			}
			want := Dest{Addr: netip.MustParseAddr(backends[i]), Port: 80, Weight: uint32(i + 1), Forward: Method(i)}
			if i == 0 {
				want.Weight = 0
			}
			d.Stats = Stats{}
			if d != want {
				t.Errorf("dest %+v, want %+v", d, want)
			}
		}
	}
	s := Service{Addr: netip.MustParseAddr("198.18.0.20"), Protocol: TCP, Port: 80}
	if err := c.DelDest(s, Dest{Addr: netip.MustParseAddr("198.18.0.21"), Port: 80}); err != nil {
		t.Fatal(err)
	}
	if err := c.DelDest(s, Dest{Addr: netip.MustParseAddr("198.18.0.21"), Port: 80}); err != nil {
		t.Errorf("removing a destination that is gone: %v", err)
	}
	if ds, _ := c.Dests(s); len(ds) != 2 {
		t.Errorf("after removing one: %+v", ds)
	}
	if err := c.DelService(s); err != nil {
		t.Fatal(err)
	}
	if err := c.DelService(s); err != nil {
		t.Errorf("removing a service that is gone: %v", err)
	}
	if svcs, _ := c.Services(); len(svcs) != len(vips)-1 {
		t.Errorf("after removal: %+v", svcs)
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if svcs, _ := c.Services(); len(svcs) != 0 {
		t.Errorf("after a flush: %+v", svcs)
	}
}

// TestRootSyncDaemons: a master and a backup, each once, listed with their
// interface and sync ID, and stopped - a second stop is not an error.
func TestRootSyncDaemons(t *testing.T) {
	c := open(t)
	ifc := testns.Dummy(t, "gonetsync", false)
	testns.Addr(t, ifc.Index, netip.MustParsePrefix("198.18.0.11/24"))
	backup := Daemon{Interface: "gonetsync", SyncID: 42}
	master := Daemon{Master: true, Interface: "gonetsync", SyncID: 42}
	for _, d := range []Daemon{backup, master} {
		if err := c.AddDaemon(d); err != nil {
			t.Fatalf("starting the %s: %v", d.Role(), err)
		}
	}
	t.Cleanup(func() { _ = c.DelDaemon(true); _ = c.DelDaemon(false) })
	if err := c.AddDaemon(master); err == nil {
		t.Error("a second master started")
	}
	ds, err := c.Daemons()
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]Daemon{}
	for _, d := range ds {
		roles[d.Role()] = d
	}
	if roles["master"] != master || roles["backup"] != backup || len(ds) != 2 {
		t.Errorf("the daemons: %+v", ds)
	}
	if err := c.DelDaemon(true); err != nil {
		t.Fatal(err)
	}
	if err := c.DelDaemon(true); err != nil {
		t.Errorf("stopping a master that is not running: %v", err)
	}
	if ds, _ := c.Daemons(); len(ds) != 1 || ds[0] != backup {
		t.Errorf("after stopping the master: %+v", ds)
	}
}

func TestPersistenceUnderASecondIsOff(t *testing.T) {
	for _, p := range []time.Duration{-time.Hour, -1, 0, 999 * time.Millisecond} {
		s := Service{Addr: netip.MustParseAddr("192.0.2.10"), Protocol: TCP, Port: 80, Persistence: p}
		got, ok := parseService(netlink.ParseAttrs(serviceAttrs(s, true))[0].Data)
		if !ok || got.Persistence != 0 {
			t.Errorf("persistence %v read back as %v %v", p, got.Persistence, ok)
		}
	}
	s := Service{Addr: netip.MustParseAddr("192.0.2.10"), Protocol: TCP, Port: 80, Persistence: 1 << 62}
	if got, _ := parseService(netlink.ParseAttrs(serviceAttrs(s, true))[0].Data); got.Persistence != math.MaxUint32*time.Second {
		t.Errorf("a persistence past 32 bits of seconds read back as %v", got.Persistence)
	}
}
