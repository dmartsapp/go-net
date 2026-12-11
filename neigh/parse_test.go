package neigh

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

// ndMsg builds a netlink neighbour message's data the way the kernel lays it
// out: struct ndmsg, then each attribute padded to four bytes.
func ndMsg(family byte, ifindex int32, state uint16, flags byte, addr, mac []byte) []byte {
	b := []byte{family, 0, 0, 0}
	b = binary.LittleEndian.AppendUint32(b, uint32(ifindex))
	b = binary.LittleEndian.AppendUint16(b, state)
	b = append(b, flags, 0)
	attr := func(typ uint16, val []byte) {
		if val == nil {
			return
		}
		b = binary.LittleEndian.AppendUint16(b, uint16(4+len(val)))
		b = binary.LittleEndian.AppendUint16(b, typ)
		b = append(b, val...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	attr(ndaDst, addr)
	attr(ndaLLAddr, mac)
	return b
}

func text(n Neighbour) string {
	return n.Addr.String() + " " + n.MAC.String() + " " + n.Interface + " " + n.State.String() + map[bool]string{true: " router", false: ""}[n.Router]
}

func TestParseNdMsg(t *testing.T) {
	names := map[int]string{2: "eth0"}
	mac := []byte{0x60, 0xd8, 0xa4, 0x35, 0x8b, 0x04}
	ll := netip.MustParseAddr("fe80::62d8:a4ff:fe35:8b04").As16()
	for _, c := range []struct {
		name       string
		data       []byte
		ok, listed bool
		want       string
	}{
		{"reachable", ndMsg(2, 2, 0x02, 0, []byte{192, 168, 1, 254}, mac), true, true, "192.168.1.254 60:d8:a4:35:8b:04 eth0 REACHABLE"},
		{"failed, no MAC", ndMsg(2, 2, 0x20, 0, []byte{192, 168, 1, 77}, nil), true, true, "192.168.1.77  eth0 FAILED"},
		{"zero MAC", ndMsg(2, 2, 0x01, 0, []byte{192, 168, 1, 78}, make([]byte, 6)), true, true, "192.168.1.78  eth0 INCOMPLETE"},
		{"IPv6 router", ndMsg(10, 2, 0x04, 0x80, ll[:], mac), true, true, "fe80::62d8:a4ff:fe35:8b04%eth0 60:d8:a4:35:8b:04 eth0 STALE router"},
		{"NOARP", ndMsg(2, 2, 0x40, 0, []byte{127, 0, 0, 1}, mac), true, false, "127.0.0.1 60:d8:a4:35:8b:04 eth0 NOARP"},
		{"multicast", ndMsg(2, 2, 0x80, 0, []byte{224, 0, 0, 251}, mac), true, false, "224.0.0.251 60:d8:a4:35:8b:04 eth0 PERMANENT"},
		{"broadcast MAC", ndMsg(2, 2, 0x80, 0, []byte{192, 168, 1, 255}, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), true, false, "192.168.1.255 ff:ff:ff:ff:ff:ff eth0 PERMANENT"},
		{"bridge family", ndMsg(7, 2, 0x02, 0, nil, mac), false, false, ""},
		{"no address", ndMsg(2, 2, 0x02, 0, nil, mac), false, false, ""},
	} {
		got, ok, listed, err := parseNdMsg(c.data, binary.LittleEndian, names)
		if err != nil || ok != c.ok || listed != c.listed || (ok && text(got) != c.want) {
			t.Errorf("%s: %q %v %v %v, want %q %v %v", c.name, text(got), ok, listed, err, c.want, c.ok, c.listed)
		}
		if ok && got.Index != 2 {
			t.Errorf("%s: index %d", c.name, got.Index)
		}
	}
	bad := ndMsg(2, 2, 0x02, 0, []byte{192, 168, 1, 1}, nil)
	binary.LittleEndian.PutUint16(bad[12:14], 200) // an attribute longer than the message
	if _, _, _, err := parseNdMsg(bad, binary.LittleEndian, names); err == nil {
		t.Error("an attribute past the end: want an error")
	}
	if _, _, _, err := parseNdMsg([]byte{2, 0, 0}, binary.LittleEndian, names); err == nil {
		t.Error("a short header: want an error")
	}
}

func FuzzParseNdMsg(f *testing.F) {
	f.Add(ndMsg(2, 2, 0x02, 0, []byte{192, 168, 1, 254}, []byte{1, 2, 3, 4, 5, 6}))
	f.Add([]byte{10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 255, 255})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _, _ = parseNdMsg(b, binary.LittleEndian, nil)
	})
}

// winRowBytes builds one MIB_IPNET_ROW2.
func winRowBytes(family uint16, addr []byte, ifindex uint32, mac []byte, state uint32, router bool) []byte {
	r := make([]byte, winRow)
	binary.LittleEndian.PutUint16(r[0:2], family)
	if family == 2 {
		copy(r[4:8], addr)
	} else {
		copy(r[8:24], addr)
	}
	binary.LittleEndian.PutUint32(r[28:32], ifindex)
	copy(r[40:72], mac)
	binary.LittleEndian.PutUint32(r[72:76], uint32(len(mac)))
	binary.LittleEndian.PutUint32(r[76:80], state)
	if router {
		r[80] = 1
	}
	return r
}

func TestParseWinTable(t *testing.T) {
	mac := []byte{0x60, 0xd8, 0xa4, 0x35, 0x8b, 0x04}
	ll := netip.MustParseAddr("fe80::1").As16()
	rows := [][]byte{
		winRowBytes(2, []byte{192, 168, 1, 254}, 7, mac, 5, false),
		winRowBytes(2, []byte{192, 168, 1, 9}, 7, []byte{0, 0, 0, 0, 0, 0}, 0, false),
		winRowBytes(23, ll[:], 7, mac, 4, true),
		winRowBytes(2, []byte{224, 0, 0, 22}, 7, []byte{1, 0, 0x5e, 0, 0, 0x16}, 6, false),
		winRowBytes(2, []byte{255, 255, 255, 255}, 7, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 6, false),
		winRowBytes(17, nil, 7, mac, 5, false), // another family
	}
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
	b = append(b, 0, 0, 0, 0)
	for _, r := range rows {
		b = append(b, r...)
	}
	got, err := parseWinTable(b, map[int]string{7: "Ethernet 2"})
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	for i, want := range []string{
		"192.168.1.254 60:d8:a4:35:8b:04 Ethernet 2 REACHABLE",
		"192.168.1.9  Ethernet 2 FAILED",
		"fe80::1%Ethernet 2 60:d8:a4:35:8b:04 Ethernet 2 STALE router",
	} {
		if text(got[i]) != want || got[i].Index != 7 {
			t.Errorf("row %d: %q, want %q", i, text(got[i]), want)
		}
	}
	if _, err := parseWinTable(b[:100], nil); err == nil || !strings.Contains(err.Error(), "says it has 6 rows") {
		t.Errorf("truncated: %v", err)
	}
	if _, err := parseWinTable([]byte{1}, nil); err == nil {
		t.Error("no header: want an error")
	}
}
