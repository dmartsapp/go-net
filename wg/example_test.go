package wg_test

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"time"

	"github.com/dmartsapp/go-net/wg"
)

// A tunnel between two sites. Site A has a public address and listens; site
// B, behind NAT, reaches out to it and has a network for A to reach. This is
// site A; site B is in the SetPeerAsRoot example.
func Example() {
	keyA, err := wg.NewKey() // kept by site A; site B gets keyA.Public()
	if err != nil {
		log.Fatal(err)
	}
	publicB, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=") // from site B
	if err != nil {
		log.Fatal(err)
	}

	err = wg.AddAsRoot("wg0", keyA,
		wg.Listen(51820),
		wg.Address(netip.MustParsePrefix("10.9.0.1/24")))
	if err != nil {
		log.Fatal(err)
	}
	// B's tunnel address, and the network behind B: both routed through wg0.
	err = wg.SetPeerAsRoot("wg0", publicB,
		wg.Allow(netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("192.168.20.0/24")))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("give site B this public key:", keyA.Public())
}

func ExampleNewKey() {
	key, err := wg.NewKey() // as wg genkey makes one
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("private (keep it):", key)
	fmt.Println("public (give it): ", key.Public())
}

func ExampleNewPresharedKey() {
	psk, err := wg.NewPresharedKey() // as wg genpsk; both peers are given it
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(psk)
}

func ExampleParseKey() {
	// A private key as wg genkey writes it.
	key, err := wg.ParseKey("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(key.Public())

	_, err = wg.ParseKey("not a key")
	fmt.Println(err)
	// Output:
	// HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
	// wg: a key is 32 bytes in base64 (44 characters, as wg genkey writes)
}

func ExampleKey() {
	var k wg.Key // the zero key: none
	fmt.Println(k.IsZero())

	k, err := wg.ParseKey("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(k.IsZero(), len(k))
	// Output:
	// true
	// false 32
}

func ExampleKey_Public() {
	private, err := wg.ParseKey("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(private.Public()) // as wg pubkey prints it
	// Output: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
}

func ExampleKey_String() {
	key, err := wg.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	s := key.String() // keep this: in a file only root reads
	back, err := wg.ParseKey(s)
	fmt.Println(len(s), back == key, err)
	// Output: 44 true <nil>
}

func ExampleKey_IsZero() {
	var peer wg.Key
	fmt.Println(peer.IsZero()) // not set yet

	peer, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
	fmt.Println(peer.IsZero(), err)
	// Output:
	// true
	// false <nil>
}

func ExampleAddAsRoot() {
	key, err := wg.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	// Up, listening on 51820, with its tunnel addresses; MTU 1420 unless MTU.
	err = wg.AddAsRoot("wg0", key,
		wg.Listen(51820),
		wg.Address(netip.MustParsePrefix("10.9.0.1/24"), netip.MustParsePrefix("fd09::1/64")))
	if err != nil {
		log.Fatal(err) // syscall.EEXIST if wg0 is there; the interface is removed on any other failure
	}
}

func ExampleOption() {
	key, err := wg.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	// Options are optional; collected first, then given together.
	opts := []wg.Option{wg.Address(netip.MustParsePrefix("10.9.0.2/24"))}
	if public := true; public {
		opts = append(opts, wg.Listen(51820))
	}
	if err := wg.AddAsRoot("wg0", key, opts...); err != nil {
		log.Fatal(err)
	}
}

func ExampleListen() {
	key, err := wg.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	// A device others reach listens on a known port; one that only reaches
	// out may leave it to the kernel.
	if err := wg.AddAsRoot("wg0", key, wg.Listen(51820)); err != nil {
		log.Fatal(err)
	}
}

func ExampleAddress() {
	key, err := wg.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	err = wg.AddAsRoot("wg0", key, wg.Address(
		netip.MustParsePrefix("10.9.0.1/24"), // the tunnel's network: 10.9.0.0/24 is routed through wg0
		netip.MustParsePrefix("fd09::1/64"),
	))
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleMTU() {
	key, err := wg.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	// Over a path that carries less than 1500 bytes (PPPoE: 1492).
	if err := wg.AddAsRoot("wg0", key, wg.MTU(1412)); err != nil {
		log.Fatal(err)
	}
}

// Site B: behind NAT, it starts the tunnel to site A's public address.
func ExampleSetPeerAsRoot() {
	keyB, err := wg.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	publicA, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=") // from site A
	if err != nil {
		log.Fatal(err)
	}
	if err := wg.AddAsRoot("wg0", keyB, wg.Address(netip.MustParsePrefix("10.9.0.2/24"))); err != nil {
		log.Fatal(err)
	}
	err = wg.SetPeerAsRoot("wg0", publicA,
		wg.Endpoint("198.51.100.1:51820"), // and so a keepalive every 25 s
		wg.Allow(netip.MustParsePrefix("10.9.0.1/32")))
	if err != nil {
		log.Fatal(err)
	}
}

func ExamplePeerOption() {
	publicA, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
	if err != nil {
		log.Fatal(err)
	}
	// Only what is given changes: here the keepalive, nothing else.
	opts := []wg.PeerOption{wg.KeepAlive(10 * time.Second)}
	if err := wg.SetPeerAsRoot("wg0", publicA, opts...); err != nil {
		log.Fatal(err)
	}
}

func ExampleEndpoint() {
	peer, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
	if err != nil {
		log.Fatal(err)
	}
	// A name or an address, with the port. Looked up now, once.
	if err := wg.SetPeerAsRoot("wg0", peer, wg.Endpoint("vpn.example.com:51820")); err != nil {
		log.Fatal(err)
	}
}

func ExampleAllow() {
	peer, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
	if err != nil {
		log.Fatal(err)
	}
	// Replaces what the peer had: routes come for the new networks and go for
	// the dropped ones. A network another interface routes is refused.
	err = wg.SetPeerAsRoot("wg0", peer, wg.Allow(
		netip.MustParsePrefix("10.9.0.2/32"),
		netip.MustParsePrefix("192.168.20.0/24"),
	))
	if err != nil {
		log.Fatal(err)
	}
	// The routing table left alone: routes are another program's business.
	err = wg.SetPeerAsRoot("wg0", peer, wg.Allow(netip.MustParsePrefix("172.16.0.0/16")), wg.NoRoutes)
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleKeepAlive() {
	peer, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
	if err != nil {
		log.Fatal(err)
	}
	// Endpoint turns on wg.DefaultKeepAlive; KeepAlive(0) turns it off.
	err = wg.SetPeerAsRoot("wg0", peer, wg.Endpoint("198.51.100.1:51820"), wg.KeepAlive(0))
	if err != nil {
		log.Fatal(err)
	}
}

func ExamplePresharedKey() {
	peer, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
	if err != nil {
		log.Fatal(err)
	}
	psk, err := wg.NewPresharedKey() // the other side gets the same key
	if err != nil {
		log.Fatal(err)
	}
	if err := wg.SetPeerAsRoot("wg0", peer, wg.PresharedKey(psk)); err != nil {
		log.Fatal(err)
	}
}

func ExampleRemovePeerAsRoot() {
	peer, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
	if err != nil {
		log.Fatal(err)
	}
	// The peer goes, and the routes to the networks it was allowed.
	if err := wg.RemovePeerAsRoot("wg0", peer); err != nil {
		log.Fatal(err)
	}
}

func ExampleShowAsRoot() {
	d, err := wg.ShowAsRoot("wg0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s %s port %d\n", d.Name, d.Public, d.Listen)
	for _, p := range d.Peers {
		fmt.Println(p.Public, p.Endpoint, p.Allowed)
		if p.LastHandshake.IsZero() {
			fmt.Println("  no handshake yet")
		} else {
			fmt.Printf("  handshake %s ago, %d bytes in, %d out\n", time.Since(p.LastHandshake).Round(time.Second), p.Received, p.Sent)
		}
	}
}

func ExampleDevice() {
	d, err := wg.ShowAsRoot("wg0")
	if err != nil {
		log.Fatal(err)
	}
	// Give the peers this:
	fmt.Println(d.Public, d.Listen)
	fmt.Println(len(d.Peers), "peers")
}

func ExampleDevice_Peer() {
	peer, err := wg.ParseKey("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
	if err != nil {
		log.Fatal(err)
	}
	d, err := wg.ShowAsRoot("wg0")
	if err != nil {
		log.Fatal(err)
	}
	p, ok := d.Peer(peer)
	if !ok {
		log.Fatal("wg0 has no such peer")
	}
	// A tunnel in use handshakes every two minutes.
	if time.Since(p.LastHandshake) > 3*time.Minute {
		fmt.Println("the peer is not answering")
	}
}

func ExamplePeer() {
	d, err := wg.ShowAsRoot("wg0")
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range d.Peers {
		fmt.Printf("%s at %v, allowed %v, keepalive %v, preshared %v\n", p.Public, p.Endpoint, p.Allowed, p.KeepAlive, p.Preshared)
	}
}

func ExampleDeleteAsRoot() {
	// With its addresses and routes.
	if err := wg.DeleteAsRoot("wg0"); err != nil {
		log.Fatal(err)
	}
}

// readCert and readCRL read the PEM files a CA such as go-net/ca writes
// (Cert.Save, Authority.CRL), with the standard library alone.
func readCert(path string) *x509.Certificate {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the example's own file names
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		log.Fatalf("%s: no PEM", path)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	return c
}

func readCRL(path string) *x509.RevocationList {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the example's own file names
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		log.Fatalf("%s: no PEM", path)
	}
	l, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	return l
}

// A peer from its certificate: checked against the root this machine trusts
// and the issuer's published CRL, then set with the key and addresses the
// certificate holds. The peer sent peer-b.crt and the intermediate that
// issued it; the root and the CRL come from the CA.
func ExampleCheckCert() {
	roots := x509.NewCertPool()
	roots.AddCert(readCert("/etc/wg-pki/root.crt"))
	p, err := wg.CheckCert(readCert("peer-b.crt"), roots,
		wg.Intermediates(readCert("issuing.crt")),
		wg.CRL(readCRL("/etc/wg-pki/issuing.crl")))
	if err != nil {
		log.Fatal(err) // errors.Is(err, wg.ErrRevoked), wg.ErrExpired, wg.ErrStaleCRL
	}
	err = wg.SetPeerAsRoot("wg0", p.Key, wg.Endpoint("site-b.example.com:51820"), wg.Allow(p.Allowed...))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s until %s\n", p.Name, p.Expires.Format(time.DateOnly))
}

// What a certificate says about its peer, once checked.
func ExampleCertified() {
	roots := x509.NewCertPool()
	roots.AddCert(readCert("root.crt"))
	p, err := wg.CheckCert(readCert("peer-b.crt"), roots)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(p.Name, p.Key, p.Allowed)
	if time.Until(p.Expires) < 7*24*time.Hour {
		fmt.Println("renew it: it ends", p.Expires.Format(time.DateOnly))
	}
}

// The options CheckCert takes: none are needed when the root signed the
// certificate itself and revocation is not checked.
func ExampleCertOption() {
	opts := []wg.CertOption{
		wg.Intermediates(readCert("issuing.crt")),
		wg.CRL(readCRL("issuing.crl"), readCRL("root.crl")),
	}
	roots := x509.NewCertPool()
	roots.AddCert(readCert("root.crt"))
	if _, err := wg.CheckCert(readCert("peer-b.crt"), roots, opts...); err != nil {
		log.Fatal(err)
	}
}

// The intermediate that issued the peer's certificate, sent with it.
func ExampleIntermediates() {
	roots := x509.NewCertPool()
	roots.AddCert(readCert("root.crt"))
	_, err := wg.CheckCert(readCert("peer-b.crt"), roots, wg.Intermediates(readCert("issuing.crt")))
	fmt.Println(err)
}

// A revoked peer is refused before anything is set; fetch the CRL again
// when it is out of date.
func ExampleCRL() {
	roots := x509.NewCertPool()
	roots.AddCert(readCert("root.crt"))
	_, err := wg.CheckCert(readCert("peer-b.crt"), roots, wg.CRL(readCRL("root.crl")))
	switch {
	case errors.Is(err, wg.ErrRevoked):
		fmt.Println("revoked: take the peer out (RemovePeerAsRoot)")
	case errors.Is(err, wg.ErrStaleCRL):
		fmt.Println("the CRL is out of date: fetch the new one")
	}
}

// A WireGuard public key as crypto/ecdh's key: what go-net/ca's
// Authority.IssueFor certifies.
func ExampleKey_ECDH() {
	key, err := wg.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	pub := key.Public().ECDH() // send this to the CA: ca.IssueFor("peer-a", pub, ca.Also("10.9.0.2"))
	fmt.Println(len(pub.Bytes()), "bytes")
	// Output: 32 bytes
}
