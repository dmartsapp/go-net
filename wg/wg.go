// Package wg sets up WireGuard tunnels on Linux: an encrypted link between two
// machines - on different networks, across the internet - that each side sees
// as an interface with addresses and routes.
//
// Each machine has a key pair: NewKey makes the private key, Key.Public the
// public one it gives its peers. The keys are WireGuard's own (Curve25519) and
// read and write as the wg tool's do, so either side may be set up with wg(8).
//
//	key, err := wg.NewKey() // keep it: wg.ParseKey(key.String()) reads it back
//	err = wg.AddAsRoot("wg0", key, wg.Listen(51820), wg.Address(netip.MustParsePrefix("10.9.0.1/24")))
//	err = wg.SetPeerAsRoot("wg0", theirPublicKey,
//		wg.Endpoint("peer.example.com:51820"),
//		wg.Allow(netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("192.168.20.0/24")))
//	dev, err := wg.ShowAsRoot("wg0") // peers, handshakes, bytes
//	err = wg.DeleteAsRoot("wg0")
//
// The interface is made by go-net/iface, its addresses by go-net/addr and the
// routes to what its peers allow by go-net/route; only the keys and peers are
// WireGuard's own (its generic netlink family, through go-net/netlink).
//
// Every function but NewKey, NewPresharedKey and ParseKey needs root
// (CAP_NET_ADMIN), and ends in AsRoot; it needs the wireguard kernel module
// too (in Linux since 5.6). On other systems they return an error that wraps
// errors.ErrUnsupported.
package wg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"time"
)

// Key is a WireGuard key: a private key, a public key or a preshared key. Its
// String is the base64 the wg tool reads and writes.
type Key [32]byte

// NewKey makes a private key, as wg genkey does.
func NewKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return Key{}, err
	}
	// Clamped as Curve25519 uses it, so the key reads the same everywhere.
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return k, nil
}

// NewPresharedKey makes a key two peers may share as well (wg genpsk): one
// more secret for the handshake, against a future break of Curve25519.
func NewPresharedKey() (Key, error) {
	var k Key
	_, err := rand.Read(k[:])
	return k, err
}

var errKey = errors.New("wg: a key is 32 bytes in base64 (44 characters, as wg genkey writes)")

// ParseKey reads a key as String writes it.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return Key{}, errKey
	}
	copy(k[:], b)
	return k, nil
}

// String is the key in base64.
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Public is the public key of k, a private key (wg pubkey).
func (k Key) Public() Key {
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil { // only for a length other than 32
		panic(err)
	}
	var p Key
	copy(p[:], priv.PublicKey().Bytes())
	return p
}

// IsZero is whether k is the zero key: no key.
func (k Key) IsZero() bool { return k == Key{} }

// Device is a WireGuard interface as the kernel has it.
type Device struct {
	Name   string
	Public Key // its public key: what its peers are given
	Listen int // the UDP port it listens on
	Peers  []Peer
}

// Peer is one of a device's peers.
type Peer struct {
	Public    Key
	Endpoint  netip.AddrPort // where it is sent to: as set, or where it was last heard from
	Allowed   []netip.Prefix // the addresses it may send from, and is sent to
	KeepAlive time.Duration  // 0: off
	// LastHandshake is when the two last agreed on keys; zero before the
	// first. A tunnel in use handshakes every two minutes.
	LastHandshake  time.Time
	Received, Sent uint64 // bytes
	Preshared      bool   // it has a preshared key
}

// Peer is the peer with public key k, if d has it.
func (d Device) Peer(k Key) (Peer, bool) {
	for _, p := range d.Peers {
		if p.Public == k {
			return p, true
		}
	}
	return Peer{}, false
}

// Option sets up a device in AddAsRoot. Every one is optional.
type Option func(*device)

type device struct {
	listen int
	addrs  []netip.Prefix
	mtu    int
}

// Listen makes the device listen on UDP port n, for peers that reach it
// first. Without it the kernel picks a free port: enough for a device that
// only reaches out (Endpoint on its peers), not for one others reach.
func Listen(n int) Option { return func(d *device) { d.listen = n } }

// Address puts addresses on the device, each with its network's length
// (10.9.0.1/24): the tunnel's own addresses.
func Address(ps ...netip.Prefix) Option {
	return func(d *device) { d.addrs = append(d.addrs, ps...) }
}

// DefaultMTU leaves room for WireGuard's headers inside a 1500-byte link, over
// IPv4 or IPv6.
const DefaultMTU = 1420

// MTU sets the device's MTU; by default DefaultMTU.
func MTU(n int) Option { return func(d *device) { d.mtu = n } }

func deviceOptions(opts []Option) device {
	d := device{mtu: DefaultMTU}
	for _, o := range opts {
		if o != nil {
			o(&d)
		}
	}
	return d
}

// PeerOption sets up a peer in SetPeerAsRoot. Every one is optional.
type PeerOption func(*peer)

type peer struct {
	endpoint   string
	allowed    []netip.Prefix
	allowGiven bool
	keepAlive  time.Duration
	keepGiven  bool
	preshared  Key
	noRoutes   bool
}

// Endpoint is where the peer is reached: host:port, a name or an address. One
// side of a tunnel needs it for the other - the side that starts it; the other
// learns it from the first packet, and follows the peer when its address
// changes. Giving it turns on KeepAlive(DefaultKeepAlive), unless KeepAlive
// says otherwise: the side that starts is the one behind NAT, as a rule.
func Endpoint(hostport string) PeerOption { return func(p *peer) { p.endpoint = hostport } }

// Allow gives the networks the peer may send from - and so the ones sent to
// it: what is sent to an address in them goes to this peer. Its own tunnel
// address (10.9.0.2/32) at least; the networks behind it too, to reach them.
// It replaces what the peer was allowed before. Each network also gets a route
// through the device, unless NoRoutes; except a default route (/0), which
// would take the tunnel's own packets.
func Allow(ps ...netip.Prefix) PeerOption {
	return func(p *peer) { p.allowed, p.allowGiven = append(p.allowed, ps...), true }
}

// DefaultKeepAlive is often enough for the NATs and firewalls in between to
// keep the way back open.
const DefaultKeepAlive = 25 * time.Second

// KeepAlive sends the peer a packet when nothing else went to it for d, so the
// way back stays open; 0 turns it off. Whole seconds, at most 65535.
func KeepAlive(d time.Duration) PeerOption {
	return func(p *peer) { p.keepAlive, p.keepGiven = d, true }
}

// PresharedKey sets a key both sides have (NewPresharedKey).
func PresharedKey(k Key) PeerOption { return func(p *peer) { p.preshared = k } }

// NoRoutes leaves the routing table alone: Allow's networks get no routes.
var NoRoutes PeerOption = func(p *peer) { p.noRoutes = true }

func peerOptions(opts []PeerOption) peer {
	var p peer
	for _, o := range opts {
		if o != nil {
			o(&p)
		}
	}
	return p
}
