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
// A peer may come with a certificate - go-net/ca's Authority.IssueFor makes
// one for a WireGuard key. CheckCert checks it against the roots this machine
// trusts and the published revocation lists, and gives the key and addresses
// to set the peer with: one root is trusted instead of every peer's key, and
// a peer's key expires and can be revoked.
//
// Every function but NewKey, NewPresharedKey, ParseKey and CheckCert needs
// root (CAP_NET_ADMIN), and ends in AsRoot; it needs the wireguard kernel
// module too (in Linux since 5.6). On other systems they return an error that
// wraps errors.ErrUnsupported.
package wg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"time"
)

// Key is a WireGuard key: a private key, a public key or a preshared key,
// 32 bytes. Its String is the base64 the wg tool reads and writes (44
// characters). A private key and a preshared key are secrets: keep them out
// of logs, and store them readable by their owner only (mode 0600).
type Key [32]byte

// NewKey makes a private key, as wg genkey does: 32 bytes from crypto/rand,
// clamped as Curve25519 uses them. The error is crypto/rand's, which on a
// working system does not happen.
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

// NewPresharedKey makes a key two peers may share as well (wg genpsk): 32
// random bytes, one more secret mixed into the handshake, against a future
// break of Curve25519. Both sides set the same one with [PresharedKey].
func NewPresharedKey() (Key, error) {
	var k Key
	_, err := rand.Read(k[:])
	return k, err
}

var errKey = errors.New("wg: a key is 32 bytes in base64 (44 characters, as wg genkey writes)")

// ParseKey reads a key as String writes it: standard base64 of exactly 32
// bytes (44 characters, with the trailing "="). Anything else, surrounding
// spaces included, is an error. It does not check what kind of key it is.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return Key{}, errKey
	}
	copy(k[:], b)
	return k, nil
}

// String is the key in standard base64, 44 characters, as wg genkey writes
// it.
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Public is the public key of k, a private key (wg pubkey): what k's peers are
// given. It works for any 32 bytes, clamped or not.
func (k Key) Public() Key {
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil { // only for a length other than 32
		panic(err)
	}
	var p Key
	copy(p[:], priv.PublicKey().Bytes())
	return p
}

// IsZero reports whether k is the zero key (32 zero bytes): no key. The AsRoot
// functions refuse it.
func (k Key) IsZero() bool { return k == Key{} }

// Device is a WireGuard interface as the kernel has it, as [ShowAsRoot]
// returns it. The private key is not included.
type Device struct {
	Name   string // the interface's name
	Public Key    // its public key: what its peers are given
	Listen int    // the UDP port it listens on (the kernel's pick without Listen)
	Peers  []Peer // its peers, in the kernel's order
}

// Peer is one of a device's peers, as [ShowAsRoot] reports it.
type Peer struct {
	// Public is the peer's public key, which identifies it.
	Public Key

	// Endpoint is where it is sent to: as set with Endpoint, or where it was
	// last heard from. The zero value when neither is known yet.
	Endpoint netip.AddrPort

	// Allowed are the networks it may send from, and is sent to (Allow).
	Allowed []netip.Prefix

	// KeepAlive is how often it is sent a keepalive when idle, in whole
	// seconds; 0 is off.
	KeepAlive time.Duration

	// LastHandshake is when the two last agreed on keys; zero before the
	// first. A tunnel in use handshakes every two minutes, so one much older
	// than that means the peer is not answering.
	LastHandshake time.Time

	// Received and Sent are the bytes received from and sent to it, since the
	// peer was added.
	Received, Sent uint64

	// Preshared is true when it has a preshared key (the key itself is not
	// shown).
	Preshared bool
}

// Peer is the peer with public key k, if d has it; ok is false otherwise.
func (d Device) Peer(k Key) (Peer, bool) {
	for _, p := range d.Peers {
		if p.Public == k {
			return p, true
		}
	}
	return Peer{}, false
}

// Option sets up a device in [AddAsRoot]. Every one is optional; when one is
// given twice the last wins, except Address, whose addresses add up.
type Option func(*device)

type device struct {
	listen int
	addrs  []netip.Prefix
	mtu    int
}

// Listen makes the device listen on UDP port n, 1 to 65535, for peers that
// reach it first; open that port in the firewall. Without it (or with 0) the
// kernel picks a free port: enough for a device that only reaches out
// (Endpoint on its peers), not for one others reach. A port another socket
// holds fails with syscall.EADDRINUSE.
func Listen(n int) Option { return func(d *device) { d.listen = n } }

// Address puts addresses on the device, each with its network's length
// (10.9.0.1/24): the tunnel's own addresses. The length gives the kernel a
// route to that network through the device. IPv6 addresses are usable at
// once (no duplicate address detection). Without it the device has no
// address.
func Address(ps ...netip.Prefix) Option {
	return func(d *device) { d.addrs = append(d.addrs, ps...) }
}

// DefaultMTU (1420 bytes) leaves room for WireGuard's 80 bytes of headers
// over IPv6 (40 IPv6, 8 UDP, 32 WireGuard) inside a 1500-byte link, so it
// fits over IPv4 or IPv6.
const DefaultMTU = 1420

// MTU sets the device's MTU in bytes; by default [DefaultMTU] (1420). Lower it
// when the path to the peers is under 1500 bytes (PPPoE: 1412, say).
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

// PeerOption sets up a peer in [SetPeerAsRoot]. Every one is optional; what
// is not given is left as the peer has it. When one is given twice the last
// wins, except Allow, whose networks add up.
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

// Endpoint is where the peer is reached: host:port, with a name or an address
// (an IPv6 address in brackets, [2001:db8::1]:51820). A name is looked up
// once, now, through the system's resolver: WireGuard keeps the address, not
// the name.
//
// One side of a tunnel needs it for the other - the side that starts it; the
// other learns it from the first packet, and follows the peer when its
// address changes. Giving it turns on KeepAlive(DefaultKeepAlive), unless
// [KeepAlive] says otherwise: the side that starts is the one behind NAT, as
// a rule. A name that does not resolve, or a missing port, fails before
// anything changes.
func Endpoint(hostport string) PeerOption { return func(p *peer) { p.endpoint = hostport } }

// Allow gives the networks the peer may send from - and so the ones sent to
// it: what is sent to an address in them goes to this peer (WireGuard's
// "AllowedIPs"). Its own tunnel address (10.9.0.2/32) at least; the networks
// behind it too, to reach them. Two peers of a device cannot share a network:
// the last set takes it.
//
// It replaces what the peer was allowed before (Allow() with no networks
// allows none). Each network also gets a route through the device, and
// networks the peer no longer has lose theirs, unless [NoRoutes]; a default
// route (/0) gets none, as it would take the tunnel's own packets. A network
// that already has a route through another interface is an error, before
// anything changes: use NoRoutes to allow it anyway.
func Allow(ps ...netip.Prefix) PeerOption {
	return func(p *peer) { p.allowed, p.allowGiven = append(p.allowed, ps...), true }
}

// DefaultKeepAlive (25 seconds) is often enough for the NATs and firewalls in
// between to keep the way back open; [Endpoint] turns it on.
const DefaultKeepAlive = 25 * time.Second

// KeepAlive sends the peer a packet when nothing else went to it for d, so
// the way back through NATs and firewalls stays open; 0 turns it off. It is
// counted in whole seconds, rounded down, at most 65535; more, or negative,
// fails before anything changes.
func KeepAlive(d time.Duration) PeerOption {
	return func(p *peer) { p.keepAlive, p.keepGiven = d, true }
}

// PresharedKey sets a key both sides have ([NewPresharedKey]); the other side
// must set the same one for the same pair, or no handshake succeeds. The
// zero key leaves the peer's key as it is; to drop one, remove the peer
// ([RemovePeerAsRoot]) and set it again.
func PresharedKey(k Key) PeerOption { return func(p *peer) { p.preshared = k } }

// NoRoutes leaves the routing table alone: Allow's networks get no routes,
// and a peer's old networks keep theirs. Use it when routes are managed
// elsewhere, or for a network already routed another way.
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
