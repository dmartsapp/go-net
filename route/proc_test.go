package route

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

// procRoute is a /proc/net/route as a little-endian kernel writes it: a default
// route through 192.168.1.254, the network itself, a route that is not up, and
// an unreachable one.
const procRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	FE01A8C0	0003	0	0	100	00000000	0	0	0
eth0	0001A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
eth1	0000000A	00000000	0000	0	0	0	000000FF	0	0	0
*	0000A8C0	00000000	0201	0	0	0	0000FFFF	0	0	0
`

// procIPv6Route holds what ip -6 route shows - a default route through a
// link-local router and an on-link /64 - and what it does not: a local address,
// a cached clone, multicast, and the kernel's null route.
const procIPv6Route = `00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0
20010db8000000010000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0
20010db8000000010000000000000005 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001 eth0
20010db8000000020000000000000007 80 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000000 00000000 00000000 01000003 eth0
ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000004 00000000 00000001 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
`

func TestParseProcRoute(t *testing.T) {
	rs, err := parseProcRoute(strings.NewReader(procRoute), binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 {
		t.Fatalf("%d routes, want 3 (one is not up): %+v", len(rs), rs)
	}
	if d := rs[0]; d.Prefix.String() != "0.0.0.0/0" || d.Gateway.String() != "192.168.1.254" || d.Interface != "eth0" || d.Metric != 100 || !d.HasMetric {
		t.Errorf("default %+v", d)
	}
	if n := rs[1]; n.Prefix.String() != "192.168.1.0/24" || n.Gateway.IsValid() || n.Reject {
		t.Errorf("network %+v", n)
	}
	if u := rs[2]; u.Prefix.String() != "192.168.0.0/16" || !u.Reject || u.Interface != "" {
		t.Errorf("unreachable %+v", u)
	}
	// A big-endian kernel writes the same table with the words the other way round.
	be := "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 C0A801FE 0003 0 0 100 00000000\n"
	if rs, err := parseProcRoute(strings.NewReader(be), binary.BigEndian); err != nil || rs[0].Gateway.String() != "192.168.1.254" {
		t.Errorf("big-endian: %v %+v", err, rs)
	}
	for name, table := range map[string]string{
		"no header":   "eth0 00000000 FE01A8C0 0003 0 0 100 00000000\n",
		"short line":  "Iface\neth0 00000000\n",
		"bad address": "Iface\neth0 0000000 FE01A8C0 0003 0 0 100 00000000\n",
		"bad mask":    "Iface\neth0 00000000 FE01A8C0 0003 0 0 100 FF00FF00\n",
		"bad metric":  "Iface\neth0 00000000 FE01A8C0 0003 0 0 x 00000000\n",
		"bad flags":   "Iface\neth0 00000000 FE01A8C0 zz 0 0 100 00000000\n",
	} {
		if _, err := parseProcRoute(strings.NewReader(table), binary.LittleEndian); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestParseProcIPv6Route(t *testing.T) {
	rs, err := parseProcIPv6Route(strings.NewReader(procIPv6Route))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 {
		t.Fatalf("%d routes, want 2: %+v", len(rs), rs)
	}
	if d := rs[0]; d.Prefix.String() != "::/0" || d.Gateway.String() != "fe80::1%eth0" || d.Metric != 1024 {
		t.Errorf("default %+v", d)
	}
	if n := rs[1]; n.Prefix.String() != "2001:db8:0:1::/64" || n.Gateway.IsValid() || n.Metric != 256 {
		t.Errorf("network %+v", n)
	}
	for name, line := range map[string]string{
		"nine fields":   "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000003\n",
		"bad address":   "0000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000003 eth0\n",
		"prefix of 129": "00000000000000000000000000000000 81 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000003 eth0\n",
	} {
		if _, err := parseProcIPv6Route(strings.NewReader(line)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestWinSockaddr(t *testing.T) {
	var v4, v6 [24]byte
	copy(v4[:], []byte{192, 168, 1, 254})
	a, _, ok := winSockaddr(2, v4)
	if !ok || a.String() != "192.168.1.254" {
		t.Errorf("AF_INET: %v %v", a, ok)
	}
	ll := netip.MustParseAddr("fe80::1").As16()
	copy(v6[4:20], ll[:])
	binary.LittleEndian.PutUint32(v6[20:24], 12)
	a, scope, ok := winSockaddr(23, v6)
	if !ok || a.String() != "fe80::1" || scope != 12 {
		t.Errorf("AF_INET6: %v %d %v", a, scope, ok)
	}
	if _, _, ok := winSockaddr(17, v4); ok {
		t.Error("another family: want not ok")
	}
}
