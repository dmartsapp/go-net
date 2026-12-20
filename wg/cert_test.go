package wg

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dmartsapp/go-net/internal/pki"
)

// testCA is a CA for the tests, made with the base go-net/ca builds on, so
// wg's tests need no ca.
type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var testSerial int64 = 1000

func mkCA(t testing.TB, name string, parent *testCA) *testCA {
	t.Helper()
	key, err := pki.NewKey(pki.P256)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := pki.KeyID(key.Public())
	testSerial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(testSerial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), SubjectKeyId: id,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	signer, issuer := key, tmpl
	if parent != nil {
		signer, issuer = parent.key, parent.cert
	}
	der, err := pki.CreateCertificate(tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{c, key}
}

// peer certifies k's public key for name and ips, valid until end.
func (a *testCA) peer(t testing.TB, name string, k Key, end time.Time, ips ...string) *x509.Certificate {
	t.Helper()
	pub := k.Public().ECDH()
	id, _ := pki.KeyID(pub)
	testSerial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(testSerial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: end, SubjectKeyId: id, KeyUsage: x509.KeyUsageKeyAgreement}
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := pki.CreateCertificate(tmpl, a.cert, pub, a.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func (a *testCA) crl(t testing.TB, next time.Time, revoked ...*x509.Certificate) *x509.RevocationList {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: next}
	for _, c := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, a.cert, a.key)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := x509.ParseRevocationList(der)
	return l
}

func poolOf(cs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range cs {
		p.AddCert(c)
	}
	return p
}

func newTestKey(t testing.TB) Key {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCheckCert(t *testing.T) {
	root := mkCA(t, "wg root", nil)
	inter := mkCA(t, "wg peers", root)
	k := newTestKey(t)
	end := time.Now().Add(12 * time.Hour).Truncate(time.Second)
	c := inter.peer(t, "peer-a", k, end, "10.9.0.2", "fd09::2")
	roots := poolOf(root.cert)

	got, err := CheckCert(c, roots, Intermediates(inter.cert))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("fd09::2/128")}
	if got.Key != k.Public() || got.Name != "peer-a" || !slices.Equal(got.Allowed, want) || !got.Expires.Equal(end) {
		t.Errorf("%+v", got)
	}
	if _, err := CheckCert(c, roots); err == nil {
		t.Error("checked without its intermediate")
	}

	bad := inter.peer(t, "peer-b", newTestKey(t), end)
	lists := CRL(inter.crl(t, end, bad), root.crl(t, end))
	if _, err := CheckCert(c, roots, Intermediates(inter.cert), lists); err != nil {
		t.Errorf("not revoked: %v", err)
	}
	_, err = CheckCert(bad, roots, Intermediates(inter.cert), lists)
	if !errors.Is(err, ErrRevoked) || !strings.HasPrefix(err.Error(), "wg: ") {
		t.Errorf("revoked: %v", err)
	}
	if _, err := CheckCert(c, roots, Intermediates(inter.cert), CRL(inter.crl(t, time.Now().Add(-time.Minute)))); !errors.Is(err, ErrStaleCRL) {
		t.Errorf("an out-of-date CRL: %v", err)
	}
	old := inter.peer(t, "old", newTestKey(t), time.Now().Add(-time.Minute))
	if _, err := CheckCert(old, roots, Intermediates(inter.cert)); !errors.Is(err, ErrExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, err := CheckCert(inter.cert, roots); err == nil || !strings.Contains(err.Error(), "not an X25519 key") {
		t.Errorf("a CA's certificate: %v", err)
	}
	if _, err := CheckCert(nil, roots); err == nil {
		t.Error("no certificate")
	}
	if _, err := CheckCert(c, nil); err == nil {
		t.Error("no roots")
	}
	if got, err := CheckCert(root.peer(t, "bare", k, end), roots, nil); err != nil || len(got.Allowed) != 0 {
		t.Errorf("a certificate with no address: %+v %v", got, err)
	}
}

func TestKeyECDH(t *testing.T) {
	k := newTestKey(t)
	pub := k.Public()
	p := pub.ECDH()
	if p == nil || string(p.Bytes()) != string(pub[:]) {
		t.Fatal("not the same key")
	}
}
