package ca

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dmartsapp/go-net/internal/pki"
)

func wgKey(t *testing.T) *ecdh.PublicKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

// A WireGuard key, certified: key agreement only, its names, no key held,
// checked by the CA and by a receiver with the published CRL, then revoked.
func TestIssueFor(t *testing.T) {
	root := must(NewRoot("wg root", Permit("10.9.0.0/16")))
	inter := must(root.NewIntermediate("wg peers"))
	pub := wgKey(t)
	c, err := inter.IssueFor("peer-a", pub, Also("10.9.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	l := c.Leaf
	if l.KeyUsage != x509.KeyUsageKeyAgreement || len(l.ExtKeyUsage) != 0 || c.Key != nil {
		t.Errorf("usage %v, ext %v, key %v", l.KeyUsage, l.ExtKeyUsage, c.Key)
	}
	if l.Subject.CommonName != "peer-a" || len(l.IPAddresses) != 1 || l.IPAddresses[0].String() != "10.9.0.2" {
		t.Errorf("names: %q %v %v", l.Subject.CommonName, l.DNSNames, l.IPAddresses)
	}
	if got, err := pki.AgreementKey(l); err != nil || !got.Equal(pub) {
		t.Errorf("the key: %v", err)
	}
	if err := inter.Check(l); err != nil {
		t.Errorf("Check: %v", err)
	}
	trust := pki.Trust{Roots: root.Pool(), Intermediates: c.Chain}
	if _, err := pki.Check(l, trust); err != nil {
		t.Errorf("a receiver's check: %v", err)
	}

	if err := inter.Revoke(l.SerialNumber); err != nil {
		t.Fatal(err)
	}
	if err := inter.Check(l); !errors.Is(err, ErrRevoked) || !strings.HasPrefix(err.Error(), "ca: ") {
		t.Errorf("Check after Revoke: %v", err)
	}
	crl, err := pki.ParseCRL(must(inter.CRL()))
	if err != nil {
		t.Fatal(err)
	}
	trust.CRLs = []*x509.RevocationList{crl}
	if _, err := pki.Check(l, trust); !errors.Is(err, ErrRevoked) {
		t.Errorf("a receiver with the CRL: %v", err)
	}

	// Its name may be an identity; a name outside Permit is refused.
	if c, err := inter.IssueFor("office router", wgKey(t), Also("10.9.1.1")); err != nil || c.Leaf.Subject.CommonName != "office router" || len(c.Leaf.DNSNames) != 0 {
		t.Errorf("an identity: %v", err)
	}
	if _, err := inter.IssueFor("peer-b", wgKey(t), Also("10.10.0.2")); err == nil {
		t.Error("an address outside Permit")
	}
}

func TestIssueForRefuses(t *testing.T) {
	root := must(NewRoot("root"))
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := root.IssueFor("x", &signer.PublicKey); err == nil || !strings.Contains(err.Error(), "Sign") {
		t.Errorf("a key that signs: %v", err)
	}
	p256, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, err := root.IssueFor("x", p256.PublicKey()); !errors.Is(err, ErrWeakKey) {
		t.Errorf("ECDH P-256: %v", err)
	}
	for name, f := range map[string]func() error{
		"NewKey":          func() error { _, err := NewKey(Key(X25519)); return err },
		"NewRoot":         func() error { _, err := NewRoot("r", Key(X25519)); return err },
		"NewIntermediate": func() error { _, err := root.NewIntermediate("i", Key(X25519)); return err },
		"Issue":           func() error { _, err := root.Issue("a.test", Key(X25519)); return err },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "cannot sign") {
			t.Errorf("%s with Key(X25519): %v", name, err)
		}
	}
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	b, err := pki.KeyPEM(x)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKey(b); err == nil || !strings.Contains(err.Error(), "cannot sign") {
		t.Errorf("ParseKey of an X25519 key: %v", err)
	}
	if a, err := ParseAlgorithm("x25519"); a != X25519 || err != nil || a.String() != "X25519" {
		t.Errorf("ParseAlgorithm: %v %v", a, err)
	}
	if a, err := AlgorithmOf(x.PublicKey()); a != X25519 || err != nil {
		t.Errorf("AlgorithmOf: %v %v", a, err)
	}
}

// openssl reads the certificate as an X25519 key for key agreement, and
// verifies it.
func TestIssueForOpenSSL(t *testing.T) {
	bin := openssl(t)
	root := must(NewRoot("wg root"))
	c := must(root.IssueFor("peer-a", wgKey(t), Also("10.9.0.2")))
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	out := run(t, bin, "x509", "-noout", "-text", "-in", write(t, at("peer.pem"), CertPEM(c.Leaf)))
	for _, want := range []string{"X25519", "Key Agreement", "IP Address:10.9.0.2"} {
		if !strings.Contains(out, want) {
			t.Errorf("openssl x509 says no %q:\n%s", want, out)
		}
	}
	run(t, bin, "verify", "-CAfile", write(t, at("root.pem"), CertPEM(root.Cert)), at("peer.pem"))
}
