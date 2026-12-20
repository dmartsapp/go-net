# wg

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/wg.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/wg)

WireGuard tunnels on Linux, without wg(8) or wg-quick: an encrypted link between two machines - on different networks, across the internet, one or both behind NAT - that each side sees as an interface with addresses and routes.

```bash
go get github.com/dmartsapp/go-net/wg@latest
```

Only the keys and peers are WireGuard's own (its generic netlink family, through [netlink](../netlink)). The interface is made by [iface](../iface) (`iface.AddWireGuardAsRoot`), its addresses by [addr](../addr) and the routes to what peers allow by [route](../route).

| Function | Needs | Linux | elsewhere |
|---|---|---|---|
| `NewKey`, `NewPresharedKey`, `ParseKey`, `Key.Public`, `Key.String`, `Key.ECDH` | any user | ✓ | ✓ |
| `CheckCert` | any user | ✓ | ✓ |
| `AddAsRoot`, `DeleteAsRoot` | root | ✓ (Linux 5.6+, or the wireguard module) | unsupported |
| `SetPeerAsRoot`, `RemovePeerAsRoot` | root | ✓ | unsupported |
| `ShowAsRoot` | root (the kernel shows WireGuard devices to root only) | ✓ | unsupported |

## Keys

Each machine makes its own private key, keeps it, and gives its peers the public one. They are WireGuard's own (Curve25519), in the base64 wg(8) reads and writes, so a side may be set up either way.

```go
key, err := wg.NewKey()            // wg genkey
pub := key.Public()                // wg pubkey: give this to the peer
s := key.String()                  // keep it: in a file only root reads
key, err = wg.ParseKey(s)          // read it back, or one wg genkey wrote
psk, err := wg.NewPresharedKey()   // wg genpsk: optional, both sides have it
```

## A tunnel between two sites

Site A has a public address, 198.51.100.1, and listens. Site B is behind NAT, reaches out to A, and has a network 192.168.20.0/24 for A to reach.

```go
// Site A
err := wg.AddAsRoot("wg0", keyA,
	wg.Listen(51820),
	wg.Address(netip.MustParsePrefix("10.9.0.1/24")))
err = wg.SetPeerAsRoot("wg0", publicB,
	wg.Allow(netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("192.168.20.0/24")))

// Site B
err := wg.AddAsRoot("wg0", keyB, wg.Address(netip.MustParsePrefix("10.9.0.2/24")))
err = wg.SetPeerAsRoot("wg0", publicA,
	wg.Endpoint("198.51.100.1:51820"), // and so a keepalive every 25 s
	wg.Allow(netip.MustParsePrefix("10.9.0.1/32")))
```

A reaches 10.9.0.2 and 192.168.20.0/24 through the tunnel (B forwards what goes on to its network: `net.ipv4.ip_forward=1`, and a route back to 10.9.0.0/24 on the network's machines, or NAT).

- **`AddAsRoot`** creates the interface, sets its key and port, gives it its addresses and MTU (1420 by default), and brings it up. If a step fails, the interface goes again.
- **`Endpoint`** is where the peer is reached: `host:port`, a name or an address. Only the side that starts needs it; the other learns it from the first packet and follows the peer when its address changes. Giving it turns on a keepalive every 25 s (`KeepAlive` to change it, `KeepAlive(0)` for none): the side that starts is the one behind NAT, as a rule, and the keepalive keeps the way back open.
- **`Allow`** gives the networks the peer may send from - and so those sent to it. It replaces what the peer had, and routes each one through the device; a network the peer no longer has loses its route. A network already routed through another interface is refused, with nothing changed: the tunnel would take that route's place. A default route (`0.0.0.0/0`) is allowed but gets no route - it would take the tunnel's own packets. **`NoRoutes`** leaves the routing table alone.
- **`SetPeerAsRoot`** sets what its options give and leaves the rest: call it again to change a peer.
- **`RemovePeerAsRoot`** removes the peer and the routes to its networks; **`DeleteAsRoot`** the device, with its addresses and routes.

## Peers from certificates

WireGuard trusts whatever key it is given, and a key never expires. With a certificate from a CA - [ca](../ca)'s `IssueFor` makes one for a WireGuard key - a peer's key is tied to a name and a tunnel address, runs out, and can be revoked, and each machine trusts one root instead of every peer's key.

```go
roots := x509.NewCertPool()
roots.AddCert(root)                                    // the CA's root certificate
p, err := wg.CheckCert(peerCert, roots,
	wg.Intermediates(issuing),                         // sent with the peer's certificate
	wg.CRL(crl))                                       // the issuer's published CRL (x509.ParseRevocationList)
// errors.Is(err, wg.ErrRevoked), wg.ErrExpired, wg.ErrStaleCRL
err = wg.SetPeerAsRoot("wg0", p.Key, wg.Endpoint("site-b.example.com:51820"), wg.Allow(p.Allowed...))
```

`CheckCert` checks the chain, the dates of the certificate and every CA above it, and the CRLs given (a CRL past its next update is refused, as it cannot say the certificate is not revoked). It needs no privileges and works on every system. `p.Allowed` holds the certificate's addresses, each as a /32 or /128; networks behind the peer are not in a certificate, so add them to `Allow` yourself. `p.Expires` is when the certificate ends.

A peer already set stays set: check again before `Expires` and when a new CRL is published, and take out a peer that fails (`RemovePeerAsRoot`). The check is the one [ca](../ca) uses on what it issues, from the same code.

## What the kernel has

```go
d, err := wg.ShowAsRoot("wg0")
for _, p := range d.Peers {
	fmt.Println(p.Public, p.Endpoint, p.Allowed, p.LastHandshake, p.Received, p.Sent)
}
p, ok := d.Peer(publicB)
```

`LastHandshake` is zero until the first; a tunnel in use handshakes every two minutes, so one older than about three minutes says the peer is not answering.

## Trying it

[examples/wg](../examples/wg) has a command for each function, and `bash examples/check-wg.sh` runs a tunnel between two sites - network namespaces joined by a routed "internet" - and checks it: pings through the tunnel and to the network behind it, the routes, a peer changed and removed (as root through sudo, with iproute2 for the lab).

```bash
cd examples
go run ./wg key > a.key && go run ./wg pub a.key
sudo go run ./wg up wg0 a.key listen=51820 address=10.9.0.1/24
sudo go run ./wg peer wg0 B_PUBLIC_KEY endpoint=203.0.113.1:51820 allow=10.9.0.2/32,192.168.20.0/24
sudo go run ./wg show wg0
sudo go run ./wg down wg0
```
