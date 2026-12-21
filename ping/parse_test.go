package ping

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// quoted4 builds what an ICMP error quotes of an IPv4 echo request: its IP
// header (with ihl words, to test options) and the ICMP header.
func quoted4(dst netip.Addr, id, seq, ihl int) []byte {
	b := make([]byte, ihl*4+8)
	b[0] = 0x40 | byte(ihl)
	b[9] = 1 // ICMP
	copy(b[16:20], dst.AsSlice())
	b[ihl*4] = byte(ipv4.ICMPTypeEcho)
	binary.BigEndian.PutUint16(b[ihl*4+4:], uint16(id))
	binary.BigEndian.PutUint16(b[ihl*4+6:], uint16(seq))
	return b
}

func quoted6(dst netip.Addr, id, seq int) []byte {
	b := make([]byte, 48)
	b[0] = 0x60
	b[6] = 58 // ICMPv6
	copy(b[24:40], dst.AsSlice())
	b[40] = byte(ipv6.ICMPTypeEchoRequest)
	binary.BigEndian.PutUint16(b[44:], uint16(id))
	binary.BigEndian.PutUint16(b[46:], uint16(seq))
	return b
}

func marshal(t *testing.T, m icmp.Message) []byte {
	t.Helper()
	b, err := m.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestQuotedEcho(t *testing.T) {
	dst4, dst6 := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")
	for _, ihl := range []int{5, 6} {
		dst, id, seq, ok := quotedEcho(v4, quoted4(dst4, 0x1234, 9, ihl))
		if !ok || dst != dst4 || id != 0x1234 || seq != 9 {
			t.Errorf("IPv4, ihl %d: got %v %#x %d %v", ihl, dst, id, seq, ok)
		}
	}
	dst, id, seq, ok := quotedEcho(v6, quoted6(dst6, 0xbeef, 65535))
	if !ok || dst != dst6 || id != 0xbeef || seq != 65535 {
		t.Errorf("IPv6: got %v %#x %d %v", dst, id, seq, ok)
	}

	notEcho := quoted4(dst4, 1, 1, 5)
	notEcho[20] = byte(ipv4.ICMPTypeEchoReply)
	udp := quoted4(dst4, 1, 1, 5)
	udp[9] = 17
	for name, d := range map[string][]byte{
		"empty": nil, "short header": quoted4(dst4, 1, 1, 5)[:19], "short ICMP": quoted4(dst4, 1, 1, 5)[:27],
		"not an echo request": notEcho, "UDP": udp, "IPv6 in IPv4": quoted6(dst6, 1, 1),
	} {
		if _, _, _, ok := quotedEcho(v4, d); ok {
			t.Errorf("IPv4 %s: accepted", name)
		}
	}
	if _, _, _, ok := quotedEcho(v6, quoted6(dst6, 1, 1)[:47]); ok {
		t.Error("short IPv6: accepted")
	}
}

func TestParse(t *testing.T) {
	router := netip.MustParseAddr("192.0.2.254")
	dst := netip.MustParseAddr("198.51.100.7")
	s := &socket{fam: v4, id: 0x4242}

	reply := marshal(t, icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: 0x4242, Seq: 3}})
	ev, ok := s.parse(reply, dst)
	if !ok || ev.key != (key{dst, 0x4242, 3}) || ev.icmpErr != nil {
		t.Errorf("echo reply: %+v %v", ev, ok)
	}

	request := marshal(t, icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 0x4242, Seq: 3}})
	if _, ok := s.parse(request, dst); ok {
		t.Error("an echo request was taken as an answer")
	}

	exceeded := marshal(t, icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quoted4(dst, 0x4242, 3, 5)}})
	ev, ok = s.parse(exceeded, router)
	if !ok || ev.key != (key{dst, 0x4242, 3}) || ev.from != router || ev.icmpErr == nil || !ev.icmpErr.TimeExceeded() || ev.icmpErr.From != router {
		t.Errorf("time exceeded: %+v %v", ev, ok)
	}

	fragNeeded := marshal(t, icmp.Message{Type: ipv4.ICMPTypeDestinationUnreachable, Code: 4, Body: &icmp.DstUnreach{Data: quoted4(dst, 0x4242, 3, 5)}})
	binary.BigEndian.PutUint16(fragNeeded[6:8], 1400)
	ev, ok = s.parse(fragNeeded, router)
	if !ok || !ev.icmpErr.TooBig() || ev.icmpErr.MTU != 1400 {
		t.Errorf("fragmentation needed: %+v %v", ev.icmpErr, ok)
	}

	// The kernel owns the identifier: answers match on address and sequence.
	k := &socket{fam: v4, id: 0x4242, kernelID: true}
	if ev, _ := k.parse(reply, dst); ev.key != (key{dst, 0, 3}) {
		t.Errorf("kernel-owned identifier: key %+v", ev.key)
	}

	s6 := &socket{fam: v6, id: 7}
	dst6, router6 := netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("2001:db8::1")
	tooBig := marshal(t, icmp.Message{Type: ipv6.ICMPTypePacketTooBig, Body: &icmp.PacketTooBig{MTU: 1280, Data: quoted6(dst6, 7, 1)}})
	ev, ok = s6.parse(tooBig, router6)
	if !ok || ev.key != (key{dst6, 7, 1}) || !ev.icmpErr.TooBig() || ev.icmpErr.MTU != 1280 || !ev.icmpErr.IPv6 {
		t.Errorf("packet too big: %+v %+v %v", ev, ev.icmpErr, ok)
	}
}

func TestICMPErrorText(t *testing.T) {
	from := netip.MustParseAddr("192.0.2.254")
	for _, c := range []struct {
		e    ICMPError
		want string
	}{
		{ICMPError{Type: 3, Code: 1, From: from}, "destination unreachable: host unreachable from 192.0.2.254"},
		{ICMPError{Type: 3, Code: 4, MTU: 1400}, "destination unreachable: fragmentation needed (MTU 1400)"},
		{ICMPError{Type: 2, IPv6: true, MTU: 1280}, "packet too big (MTU 1280)"},
		{ICMPError{Type: 3, Code: 99}, "destination unreachable (code 99)"},
		{ICMPError{Type: 11, Code: 0, From: from}, "time to live exceeded in transit from 192.0.2.254"},
		{ICMPError{Type: 12, Code: 1}, "parameter problem (code 1)"},
		{ICMPError{Type: 1, Code: 3, IPv6: true}, "destination unreachable: address unreachable"},
		{ICMPError{Type: 3, Code: 0, IPv6: true}, "hop limit exceeded in transit"},
		{ICMPError{Type: 3, Code: 1, IPv6: true}, "fragment reassembly time exceeded"},
		{ICMPError{Type: 200, Code: 2, IPv6: true}, "ICMPv6 type 200 code 2"},
	} {
		if got := c.e.Error(); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.e, got, c.want)
		}
	}
}

func TestSocketErrorText(t *testing.T) {
	e := &SocketError{Family: "IPv4", Err: syscall.EPROTONOSUPPORT, RawErr: syscall.EPERM}
	// The system's own words for each error: Solaris says "not owner" for EPERM.
	if got, want := e.Error(), "cannot open an ICMP socket for IPv4: "+syscall.EPROTONOSUPPORT.Error()+"; raw socket: "+syscall.EPERM.Error(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if !errors.Is(e, syscall.EPROTONOSUPPORT) || !errors.Is(e, syscall.EPERM) {
		t.Error("errors.Is does not find the system errors")
	}
	if got := (&SocketError{Family: "IPv6", RawErr: syscall.EPERM}).Error(); got != "cannot open an ICMP socket for IPv6: "+syscall.EPERM.Error() {
		t.Errorf("raw only: %q", got)
	}
}
