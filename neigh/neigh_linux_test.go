//go:build linux

package neigh

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/dmartsapp/go-net/neigh/internal/testns"
)

func TestRootPinLookupUnpin(t *testing.T) {
	testns.Enter(t)
	d := testns.Dummy(t, "gonetn", false)
	testns.Addr(t, d.Index, netip.MustParsePrefix("198.18.1.1/24"))
	ips := []netip.Addr{netip.MustParseAddr("198.18.1.21")}
	if testns.IPv6() {
		testns.Addr(t, d.Index, netip.MustParsePrefix("2001:db8:1::1/64"))
		ips = append(ips, netip.MustParseAddr("2001:db8:1::21"))
	}
	mac, _ := net.ParseMAC("52:54:00:00:00:21")
	for _, ip := range ips {
		// The interface is found from the address: gonetn is on its network.
		if err := PinAsRoot(ip, mac); err != nil {
			t.Fatalf("Pin %v: %v", ip, err)
		}
		n, ok, err := Lookup(ip, On("gonetn"))
		if err != nil || !ok || n.State != Permanent || n.MAC.String() != mac.String() || n.Interface != "gonetn" {
			t.Errorf("pinned %v: %+v %v %v", ip, n, ok, err)
		}
		table, err := Table()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := find(table, d.Index, ip); !ok {
			t.Errorf("%v is not in the table: %+v", ip, table)
		}
		// Pinning again replaces the entry.
		other, _ := net.ParseMAC("52:54:00:00:00:22")
		if err := PinAsRoot(ip, other, On("gonetn")); err != nil {
			t.Fatal(err)
		}
		if n, _, _ := Lookup(ip); n.MAC.String() != other.String() {
			t.Errorf("re-pinned %v: %+v", ip, n)
		}
		if err := UnpinAsRoot(ip); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := Lookup(ip); ok {
			t.Errorf("%v is still there", ip)
		}
		if err := UnpinAsRoot(ip); !errors.Is(err, syscall.ENOENT) {
			t.Errorf("unpinning %v twice: %v, want ENOENT", ip, err)
		}
	}
}

// pair is a veth pair: a here, which probes and announces; b in a second
// namespace, which answers - as a separate machine on the link would.
func pair(t *testing.T) (a, b *net.Interface, other *testns.Other) {
	testns.Enter(t)
	other = testns.NewOther(t)
	onA := []netip.Prefix{netip.MustParsePrefix("198.18.2.1/24")}
	onB := []netip.Prefix{netip.MustParsePrefix("198.18.2.2/24")}
	if testns.IPv6() {
		onA = append(onA, netip.MustParsePrefix("2001:db8:2::1/64"))
		onB = append(onB, netip.MustParsePrefix("2001:db8:2::2/64"), netip.MustParsePrefix("fe80::b/64")) // a zoned address to probe
	} else {
		t.Log("this kernel has no IPv6: IPv4 only")
	}
	a, b = testns.VethTo(t, other, "gonetpa", "gonetpb", onA, onB)
	time.Sleep(100 * time.Millisecond) // the veth carrier comes up
	return a, b, other
}

func TestRootProbe(t *testing.T) {
	a, b, _ := pair(t)
	// Only the address: the interface, its MAC and the IPv6 source are found.
	for _, ip := range families("198.18.2.2", "2001:db8:2::2", "fe80::b%gonetpa") {
		who, answered, err := ProbeAsRoot(netip.MustParseAddr(ip), time.Second)
		if err != nil || !answered || !bytes.Equal(who, b.HardwareAddr) {
			t.Errorf("Probe %s: %v %v %v, want %v", ip, who, answered, err, b.HardwareAddr)
		}
	}
	// Everything said.
	src6 := netip.MustParseAddr("2001:db8:2::1")
	for _, ip := range families("198.18.2.2", "2001:db8:2::2") {
		who, answered, err := ProbeAsRoot(netip.MustParseAddr(ip), time.Second, On("gonetpa"), MAC(a.HardwareAddr), Source(src6))
		if err != nil || !answered || !bytes.Equal(who, b.HardwareAddr) {
			t.Errorf("Probe %s, all options: %v %v %v", ip, who, answered, err)
		}
	}
	start := time.Now()
	if who, answered, err := ProbeAsRoot(netip.MustParseAddr("198.18.2.99"), 300*time.Millisecond); err != nil || answered {
		t.Errorf("nobody has .99: %v %v %v", who, answered, err)
	}
	if took := time.Since(start); took < 250*time.Millisecond || took > time.Second {
		t.Errorf("an unanswered probe waits its time: %v", took)
	}
	// IPv4 and IPv6 together, some answered and some not: an unanswered
	// IPv4 address does not use up IPv6's time.
	ips := []netip.Addr{netip.MustParseAddr("198.18.2.2"), netip.MustParseAddr("198.18.2.99"), netip.MustParseAddr("::ffff:198.18.2.2")}
	want := 1
	if testns.IPv6() {
		ips = append(ips, netip.MustParseAddr("2001:db8:2::2"), netip.MustParseAddr("2001:db8:2::99"))
		want = 2
	}
	m, err := ProbeAllAsRoot(ips, 500*time.Millisecond)
	if err != nil || len(m) != want || !bytes.Equal(m[ips[0]], b.HardwareAddr) || (want == 2 && !bytes.Equal(m[ips[3]], b.HardwareAddr)) {
		t.Errorf("ProbeAll: %v %v", m, err)
	}
	// This machine's own address is not taken by anyone else on the link.
	if who, answered, _ := ProbeAsRoot(netip.MustParseAddr("198.18.2.1"), 300*time.Millisecond); answered {
		t.Errorf("an answer for this machine's own address: %v", who)
	}
}

// packetSocket reads every frame of protocol proto arriving on the interface;
// -1 (the test marked failed) if it cannot. It may run off the test goroutine.
func packetSocket(t *testing.T, index int, proto uint16) int {
	t.Helper()
	be := binary.BigEndian.AppendUint16(nil, proto)
	p := binary.NativeEndian.Uint16(be)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(p))
	if err != nil {
		t.Error(err)
		return -1
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: p, Ifindex: index}); err != nil {
		t.Error(err)
		return -1
	}
	tv := syscall.Timeval{Usec: 100000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return fd
}

func TestRootAnnounce(t *testing.T) {
	a, b, other := pair(t)
	vip4 := netip.MustParseAddr("198.18.2.50")
	vip6 := netip.MustParseAddr("2001:db8:2::50")
	if testns.IPv6() {
		testns.Addr(t, a.Index, netip.PrefixFrom(vip6, 128)) // an IPv6 announcement is sent from the address
	}

	var arp, ip6 int
	other.Do(func() { arp, ip6 = packetSocket(t, b.Index, 0x0806), packetSocket(t, b.Index, 0x86dd) }) // sockets of b's namespace (an IPv6 one works without IPv6)
	if arp < 0 || ip6 < 0 {
		t.FailNow()
	}
	testns.Addr(t, a.Index, netip.PrefixFrom(vip4, 32))
	// The VIP is on gonetpa: announced there, as its MAC.
	if err := AnnounceAsRoot(vip4); err != nil {
		t.Fatal(err)
	}
	ops := map[uint16]bool{}
	buf := make([]byte, 1500)
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline) && len(ops) < 2; {
		n, _, err := syscall.Recvfrom(arp, buf, 0)
		if err != nil || n < 28 {
			continue
		}
		spa, _ := netip.AddrFromSlice(buf[14:18])
		tpa, _ := netip.AddrFromSlice(buf[24:28])
		if spa == vip4 && tpa == vip4 && bytes.Equal(buf[8:14], a.HardwareAddr) {
			ops[binary.BigEndian.Uint16(buf[6:8])] = true
		}
	}
	if !ops[1] || !ops[2] {
		t.Errorf("gratuitous ARP seen on the peer: %v, want a request and a reply", ops)
	}

	if !testns.IPv6() {
		return
	}
	if err := AnnounceAsRoot(vip6, On("gonetpa"), MAC(a.HardwareAddr)); err != nil {
		t.Fatal(err)
	}
	seen := false
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline) && !seen; {
		n, _, err := syscall.Recvfrom(ip6, buf, 0)
		if err != nil || n < 40+32 || buf[6] != syscall.IPPROTO_ICMPV6 {
			continue
		}
		icmp := buf[40:n]
		target, _ := netip.AddrFromSlice(icmp[8:24])
		dst, _ := netip.AddrFromSlice(buf[24:40])
		if icmp[0] == 136 && target == vip6 && icmp[4]&0x20 != 0 && dst == netip.MustParseAddr("ff02::1") && icmp[24] == 2 && bytes.Equal(icmp[26:32], a.HardwareAddr) {
			seen = true
		}
	}
	if !seen {
		t.Error("no unsolicited, overriding Neighbor Advertisement to all nodes seen on the peer")
	}
}

// Resolve asks the kernel, not the link: it works on a pair as on any network.
func TestRootResolve(t *testing.T) {
	_, b, _ := pair(t)
	for _, ip := range families("198.18.2.2", "2001:db8:2::2") {
		n, ok, err := Resolve(netip.MustParseAddr(ip), 2*time.Second)
		if err != nil || !ok || !bytes.Equal(n.MAC, b.HardwareAddr) || n.Interface != "gonetpa" {
			t.Errorf("Resolve %s: %+v %v %v, want %v on gonetpa", ip, n, ok, err, b.HardwareAddr)
		}
	}
	if n, ok, err := Resolve(netip.MustParseAddr("198.18.2.99"), 300*time.Millisecond); ok || err != nil {
		t.Errorf("nobody has .99: %+v %v %v", n, ok, err)
	}
}

// families is v4, and the v6 ones too if this kernel has IPv6.
func families(v4 string, v6 ...string) []string {
	if testns.IPv6() {
		return append([]string{v4}, v6...)
	}
	return []string{v4}
}
