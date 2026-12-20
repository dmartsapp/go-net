//go:build linux

package wg

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/dmartsapp/go-net/iface"
	"github.com/dmartsapp/go-net/route"
	"github.com/dmartsapp/go-net/wg/internal/testns"
)

func newKey(t *testing.T) Key {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func hasRoute(t *testing.T, p, dev string) bool {
	t.Helper()
	table, err := route.Table()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range table {
		if r.Prefix == netip.MustParsePrefix(p) && r.Interface == dev {
			return true
		}
	}
	return false
}

// Two devices in one namespace, each the other's peer over loopback: a packet
// to a network the far one allows makes them handshake. Their own addresses
// are /32s: a network on one would be routed to it, not through the tunnel.
func TestRootTunnel(t *testing.T) {
	testns.Enter(t)
	ka, kb := newKey(t), newKey(t)
	err := AddAsRoot("wga", ka, Listen(51820), Address(netip.MustParsePrefix("10.9.0.1/32"), netip.MustParsePrefix("fd09::1/64")))
	if errors.Is(err, syscall.EOPNOTSUPP) {
		t.Skip("no wireguard module")
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := AddAsRoot("wgb", kb, Listen(51821), MTU(1380), Address(netip.MustParsePrefix("10.8.0.1/32"), netip.MustParsePrefix("10.7.0.1/24"))); err != nil {
		t.Fatal(err)
	}
	l, err := iface.ByName("wga")
	if err != nil || l.Kind != "wireguard" || l.MTU != DefaultMTU || l.Flags&net.FlagUp == 0 {
		t.Errorf("wga %+v %v", l, err)
	}
	if l, _ := iface.ByName("wgb"); l.MTU != 1380 {
		t.Errorf("wgb MTU %d", l.MTU)
	}
	if err := AddAsRoot("wga", ka); err == nil {
		t.Error("a second wga")
	}

	psk, _ := NewPresharedKey()
	// wgb first: wga, given wgb's endpoint, starts at once, and an initiation
	// wgb cannot place is dropped (and tried again only after 5s).
	if err := SetPeerAsRoot("wgb", ka.Public(), PresharedKey(psk), Allow(netip.MustParsePrefix("10.9.0.0/24"), netip.MustParsePrefix("0.0.0.0/0"))); err != nil {
		t.Fatal(err)
	}
	if err := SetPeerAsRoot("wga", kb.Public(), Endpoint("127.0.0.1:51821"), PresharedKey(psk),
		Allow(netip.MustParsePrefix("10.8.0.0/24"), netip.MustParsePrefix("192.168.77.0/24"))); err != nil {
		t.Fatal(err)
	}
	if !hasRoute(t, "10.8.0.0/24", "wga") || !hasRoute(t, "192.168.77.0/24", "wga") || !hasRoute(t, "10.9.0.0/24", "wgb") || hasRoute(t, "0.0.0.0/0", "wgb") {
		t.Error("routes: one to each network allowed, none for /0")
	}

	d, err := ShowAsRoot("wga")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := d.Peer(kb.Public())
	if d.Name != "wga" || d.Public != ka.Public() || d.Listen != 51820 || len(d.Peers) != 1 || !ok {
		t.Fatalf("%+v", d)
	}
	if p.Endpoint.String() != "127.0.0.1:51821" || p.KeepAlive != DefaultKeepAlive || !p.Preshared || len(p.Allowed) != 2 {
		t.Errorf("%+v", p)
	}
	if d, _ := ShowAsRoot("wgb"); d.Peers[0].KeepAlive != 0 {
		t.Errorf("no endpoint given, so no keepalive: %+v", d.Peers[0])
	}

	// A packet from wga (10.9.0.1) into wgb's network: through the tunnel.
	c, err := net.Dial("udp", "10.8.0.5:9")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, _ = c.Write([]byte("hello"))
		da, _ := ShowAsRoot("wga")
		db, _ := ShowAsRoot("wgb")
		pa, pb := da.Peers[0], db.Peers[0]
		if !pa.LastHandshake.IsZero() && !pb.LastHandshake.IsZero() && pb.Received > 0 && pa.Sent > 0 {
			if pb.Endpoint.String() != "127.0.0.1:51820" {
				t.Errorf("wgb learnt wga's endpoint as %v", pb.Endpoint)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no handshake: %+v / %+v", pa, pb)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Allowed networks replaced: the route to the one dropped goes.
	if err := SetPeerAsRoot("wga", kb.Public(), Allow(netip.MustParsePrefix("10.8.0.0/24")), KeepAlive(0)); err != nil {
		t.Fatal(err)
	}
	if hasRoute(t, "192.168.77.0/24", "wga") || !hasRoute(t, "10.8.0.0/24", "wga") {
		t.Error("the dropped network's route is still there, or the kept one's is not")
	}
	if d, _ := ShowAsRoot("wga"); len(d.Peers[0].Allowed) != 1 || d.Peers[0].KeepAlive != 0 || d.Peers[0].Endpoint.Port() != 51821 {
		t.Errorf("%+v", d.Peers[0])
	}
	// A network routed through another interface: refused, nothing changed.
	if err := SetPeerAsRoot("wga", kb.Public(), Allow(netip.MustParsePrefix("10.9.0.0/24"))); err == nil {
		t.Error("took a network routed through wgb: no error")
	}
	if d, _ := ShowAsRoot("wga"); !slices.Equal(d.Peers[0].Allowed, []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}) {
		t.Errorf("changed after all: %v", d.Peers[0].Allowed)
	}
	// wgb's own network is routed through wgb already: fine.
	if err := SetPeerAsRoot("wgb", ka.Public(), Allow(netip.MustParsePrefix("10.9.0.0/24"), netip.MustParsePrefix("10.7.0.0/24"))); err != nil {
		t.Errorf("wgb's own network: %v", err)
	}

	if err := RemovePeerAsRoot("wgb", ka.Public()); err != nil {
		t.Fatal(err)
	}
	if hasRoute(t, "10.9.0.0/24", "wgb") || !hasRoute(t, "10.7.0.0/24", "wgb") {
		t.Error("removing the peer: its route goes, wgb's own network's stays")
	}
	if err := RemovePeerAsRoot("wga", kb.Public()); err != nil {
		t.Fatal(err)
	}
	if d, _ := ShowAsRoot("wga"); len(d.Peers) != 0 || hasRoute(t, "10.8.0.0/24", "wga") {
		t.Errorf("%+v", d.Peers)
	}
	if err := RemovePeerAsRoot("wga", kb.Public()); err != nil {
		t.Errorf("a peer it does not have: %v", err)
	}

	for _, name := range []string{"wga", "wgb"} {
		if err := DeleteAsRoot(name); err != nil {
			t.Error(err)
		}
	}
	if _, err := ShowAsRoot("wga"); err == nil {
		t.Error("shown after removal")
	}
}

func TestRootBadInput(t *testing.T) {
	testns.Enter(t)
	if err := AddAsRoot("wgx", Key{}); err == nil {
		t.Error("no key")
	}
	if err := AddAsRoot("wgx", newKey(t), Listen(70000)); err == nil {
		t.Error("port 70000")
	}
	err := AddAsRoot("wgx", newKey(t), Address(netip.MustParsePrefix("10.9.0.1/24")), MTU(10))
	if errors.Is(err, syscall.EOPNOTSUPP) {
		t.Skip("no wireguard module")
	}
	if err == nil {
		t.Error("MTU 10")
	}
	if _, err := iface.ByName("wgx"); err == nil {
		t.Error("a failed AddAsRoot left its interface")
	}
	if err := AddAsRoot("wgx", newKey(t)); err != nil {
		t.Fatal(err)
	}
	for _, o := range [][]PeerOption{
		{Endpoint("127.0.0.1")},
		{Endpoint("127.0.0.1:0")},
		{KeepAlive(-time.Second)},
		{KeepAlive(70000 * time.Second)},
		{Allow(netip.Prefix{})},
	} {
		if err := SetPeerAsRoot("wgx", newKey(t).Public(), o...); err == nil {
			t.Errorf("%d options taken", len(o))
		}
	}
	if err := SetPeerAsRoot("wgx", Key{}); err == nil {
		t.Error("no peer key")
	}
	if err := SetPeerAsRoot("nosuch", newKey(t).Public()); err == nil {
		t.Error("no such device")
	}
	if d, _ := ShowAsRoot("wgx"); len(d.Peers) != 0 {
		t.Errorf("a bad peer was added: %+v", d.Peers)
	}
}

// A peer set from its certificate: the kernel has the certified key and
// addresses, and a revoked certificate is refused before anything is set.
func TestRootPeerFromCert(t *testing.T) {
	testns.Enter(t)
	err := AddAsRoot("wgc", newKey(t), Listen(51830), Address(netip.MustParsePrefix("10.9.0.1/32")))
	if errors.Is(err, syscall.EOPNOTSUPP) {
		t.Skip("no wireguard module")
	}
	if err != nil {
		t.Fatal(err)
	}
	root := mkCA(t, "wg root", nil)
	k := newKey(t)
	cert := root.peer(t, "peer-a", k, time.Now().Add(time.Hour), "10.9.0.2")
	p, err := CheckCert(cert, poolOf(root.cert))
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPeerAsRoot("wgc", p.Key, Allow(p.Allowed...)); err != nil {
		t.Fatal(err)
	}
	d, err := ShowAsRoot("wgc")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := d.Peer(k.Public())
	if !ok || !slices.Equal(got.Allowed, []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32")}) {
		t.Errorf("%+v", d)
	}
	if !hasRoute(t, "10.9.0.2/32", "wgc") {
		t.Error("no route to the certified address")
	}
	revoked := CRL(root.crl(t, time.Now().Add(time.Hour), cert))
	if _, err := CheckCert(cert, poolOf(root.cert), revoked); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked: %v", err)
	}
}
