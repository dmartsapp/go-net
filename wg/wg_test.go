package wg

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/dmartsapp/go-net/netlink"
)

func hexKey(t *testing.T, s string) Key {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("%q", s)
	}
	return Key(b)
}

// RFC 7748, section 6.1: Alice's and Bob's keys.
func TestPublicKnownAnswers(t *testing.T) {
	for _, c := range []struct{ private, public string }{
		{"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"},
		{"5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"},
	} {
		if got := hexKey(t, c.private).Public(); got != hexKey(t, c.public) {
			t.Errorf("public of %s = %x", c.private, got)
		}
	}
}

func TestKeys(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if k[0]&7 != 0 || k[31]&128 != 0 || k[31]&64 == 0 {
		t.Errorf("not clamped: %x", k)
	}
	if k.IsZero() || k.Public().IsZero() || k.Public() == k {
		t.Error("an empty key pair")
	}
	s := k.String()
	if len(s) != 44 {
		t.Errorf("%q", s)
	}
	if back, err := ParseKey(s); err != nil || back != k {
		t.Errorf("ParseKey(%q) = %x, %v", s, back, err)
	}
	// What wg genkey and wg pubkey print for the same key.
	if k, err := ParseKey("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="); err != nil || k.Public().String() != "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" {
		t.Errorf("the wg tool's example key: %v %v", k.Public(), err)
	}
	for _, bad := range []string{"", "abc", "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBm=", "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmkAAA=="} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("ParseKey(%q) took it", bad)
		}
	}
	if p, err := NewPresharedKey(); err != nil || p.IsZero() {
		t.Error(p, err)
	}
}

func TestSockaddr(t *testing.T) {
	for _, s := range []string{"192.0.2.1:51820", "[2001:db8::1]:443", "[fe80::1%7]:51820"} {
		ap := netip.MustParseAddrPort(s)
		var scope uint32
		if ap.Addr().Zone() == "7" {
			scope = 7
		}
		b := sockaddr(ap, scope)
		if want := map[bool]int{true: 16, false: 28}[ap.Addr().Is4()]; len(b) != want {
			t.Errorf("%s: %d bytes", s, len(b))
		}
		if b[2] != byte(ap.Port()>>8) || b[3] != byte(ap.Port()) {
			t.Errorf("%s: the port is not big-endian: % x", s, b[:4])
		}
		if got := parseSockaddr(b); got != ap {
			t.Errorf("%s came back as %s", s, got)
		}
	}
	if got := parseSockaddr(sockaddr(netip.MustParseAddrPort("[::ffff:192.0.2.1]:1"), 0)); got.String() != "192.0.2.1:1" {
		t.Errorf("a mapped address went as %s", got)
	}
	if parseSockaddr([]byte{1, 2}).IsValid() {
		t.Error("too short")
	}
}

// A set message, read back as attributes.
func TestSetMessage(t *testing.T) {
	priv := hexKey(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	pub := priv.Public()
	b := setDevice("wg0", &priv, 51820,
		setPeer{public: pub, endpoint: netip.MustParseAddrPort("198.51.100.7:51820"), keepAlive: 25,
			allowed: []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("2001:db8::5/64")}, replaceAllowed: true},
		setPeer{public: priv, remove: true, keepAlive: -1})
	attrs := netlink.ParseAttrs(b)
	got := map[uint16][]byte{}
	for _, a := range attrs {
		got[a.Type] = a.Data
	}
	if netlink.String(got[devIfname]) != "wg0" || Key(got[devPrivateKey]) != priv || netlink.Uint16(got[devListenPort]) != 51820 {
		t.Fatalf("device attributes %v", attrs)
	}
	peers := netlink.ParseAttrs(got[devPeers])
	if len(peers) != 2 {
		t.Fatalf("%d peers", len(peers))
	}
	// The first: everything, read back as the kernel's reply would carry it.
	p := parsePeer(netlink.ParseAttrs(peers[0].Data))
	want := []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("2001:db8::/64")}
	if p.Public != pub || p.Endpoint.String() != "198.51.100.7:51820" || p.KeepAlive != 25*time.Second || !slices.Equal(p.Allowed, want) {
		t.Errorf("peer %+v", p)
	}
	flags := func(i int) uint32 {
		for _, a := range netlink.ParseAttrs(peers[i].Data) {
			if a.Type == peerFlags {
				return netlink.Uint32(a.Data)
			}
		}
		return 0
	}
	if flags(0) != flagReplaceAllowedIPs || flags(1) != flagRemoveMe {
		t.Errorf("flags %d %d", flags(0), flags(1))
	}
	if n := len(netlink.ParseAttrs(peers[1].Data)); n != 2 {
		t.Errorf("a removal carries the key and the flag only, not %d attributes", n)
	}
	// Nothing to change: just the name.
	if n := len(netlink.ParseAttrs(setDevice("wg0", nil, -1))); n != 1 {
		t.Errorf("%d attributes", n)
	}
}

// A get reply in two messages, a peer's allowed networks split between them.
func TestParseDevice(t *testing.T) {
	a, b := Key{1}, Key{2}
	allowed := func(ps ...string) []byte {
		var list []byte
		for _, s := range ps {
			p := netip.MustParsePrefix(s)
			e := netlink.AppendAttr(nil, allowedAddr, p.Addr().AsSlice())
			e = netlink.AppendAttr(e, allowedMask, []byte{byte(p.Bits())})
			list = netlink.AppendNested(list, 0, e)
		}
		return list
	}
	ts := make([]byte, 16)
	netlink.Native.PutUint64(ts, 1_700_000_000)
	peerA := netlink.AppendAttr(nil, peerPublicKey, a[:])
	peerA = netlink.AppendAttr(peerA, peerLastHandshake, ts)
	peerA = netlink.AppendAttr(peerA, peerRxBytes, []byte{0, 1, 0, 0, 0, 0, 0, 0})
	peerA = netlink.AppendAttr(peerA, peerPresharedKey, make([]byte, 32))
	peerA = netlink.AppendNested(peerA, peerAllowedIPs, allowed("10.9.0.2/32"))
	more := netlink.AppendAttr(nil, peerPublicKey, a[:])
	more = netlink.AppendNested(more, peerAllowedIPs, allowed("192.168.20.0/24"))
	peerB := netlink.AppendAttr(nil, peerPublicKey, b[:])
	psk := Key{9}
	peerB = netlink.AppendAttr(peerB, peerPresharedKey, psk[:])
	peerB = netlink.AppendAttr(peerB, peerLastHandshake, make([]byte, 16))

	head := netlink.AppendAttr(nil, devIfname, netlink.CString("wg0"))
	head = netlink.AppendAttr(head, devPublicKey, b[:])
	head = netlink.AppendAttr(head, devListenPort, netlink.U16(51820))
	m1 := netlink.AppendNested(head, devPeers, netlink.AppendNested(nil, 0, peerA))
	m2 := netlink.AppendNested(head, devPeers, netlink.AppendNested(netlink.AppendNested(nil, 0, more), 0, peerB))
	d := parseDevice([][]netlink.Attr{netlink.ParseAttrs(m1), netlink.ParseAttrs(m2)})

	if d.Name != "wg0" || d.Public != b || d.Listen != 51820 || len(d.Peers) != 2 {
		t.Fatalf("%+v", d)
	}
	pa, ok := d.Peer(a)
	if !ok || pa.Received != 256 || pa.LastHandshake.Unix() != 1_700_000_000 || pa.Preshared ||
		!slices.Equal(pa.Allowed, []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("192.168.20.0/24")}) {
		t.Errorf("%+v", pa)
	}
	if pb, _ := d.Peer(b); !pb.LastHandshake.IsZero() || !pb.Preshared {
		t.Errorf("%+v", pb)
	}
	if _, ok := d.Peer(Key{3}); ok {
		t.Error("a peer it does not have")
	}
}

func TestOptions(t *testing.T) {
	d := deviceOptions([]Option{Listen(51820), Address(netip.MustParsePrefix("10.9.0.1/24")), nil})
	if d.listen != 51820 || d.mtu != DefaultMTU || len(d.addrs) != 1 {
		t.Errorf("%+v", d)
	}
	p := peerOptions([]PeerOption{Allow(), KeepAlive(0), NoRoutes})
	if !p.allowGiven || len(p.allowed) != 0 || !p.keepGiven || !p.noRoutes {
		t.Errorf("%+v", p)
	}
}

func TestOtherSystems(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux has them")
	}
	if err := AddAsRoot("wg0", Key{1}); !errors.Is(err, errors.ErrUnsupported) {
		t.Error(err)
	}
	if _, err := ShowAsRoot("wg0"); !errors.Is(err, errors.ErrUnsupported) {
		t.Error(err)
	}
}
