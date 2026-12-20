package pki

import (
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serialN int64 = 100

func next() *big.Int { serialN++; return big.NewInt(serialN) }

func newCA(t testing.TB, name string, parent *ca, alg Algorithm, from, to time.Time) *ca {
	t.Helper()
	key, err := NewKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := KeyID(key.Public())
	tmpl := &x509.Certificate{
		SerialNumber: next(), Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: to,
		IsCA: true, BasicConstraintsValid: true, SubjectKeyId: id,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	signer, issuer := key, tmpl
	if parent != nil {
		signer, issuer = parent.key, parent.cert
	}
	tmpl.SignatureAlgorithm = SignatureFor(signer)
	der, err := CreateCertificate(tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{c, key}
}

func (a *ca) leaf(t testing.TB, cn string, pub crypto.PublicKey, from, to time.Time) *x509.Certificate {
	t.Helper()
	id, err := KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: next(), Subject: pkix.Name{CommonName: cn}, NotBefore: from, NotAfter: to,
		IPAddresses: []net.IP{net.ParseIP("10.9.0.2")}, SubjectKeyId: id, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageKeyAgreement, SignatureAlgorithm: SignatureFor(a.key),
	}
	der, err := CreateCertificate(tmpl, a.cert, pub, a.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (a *ca) crl(t testing.TB, next time.Time, revoked ...*x509.Certificate) *x509.RevocationList {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: next}
	for _, c := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, a.cert, a.key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseCRL(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func x25519(t testing.TB) *ecdh.PublicKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func pool(cs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range cs {
		p.AddCert(c)
	}
	return p
}

var (
	past   = time.Now().Add(-24 * time.Hour)
	future = time.Now().Add(24 * time.Hour)
)

// An X25519 key is certified by every kind of CA key, and its certificate
// checks out and gives the key back.
func TestX25519UnderEveryAlgorithm(t *testing.T) {
	for _, alg := range []Algorithm{P256, P384, P521, Ed25519, MLDSA65, MLDSA87, RSA4096} {
		t.Run(alg.String(), func(t *testing.T) {
			root := newCA(t, "root", nil, alg, past, future)
			pub := x25519(t)
			c := root.leaf(t, "peer-a", pub, past, future)
			chain, err := Check(c, Trust{Roots: pool(root.cert)})
			if err != nil || len(chain) != 2 {
				t.Fatalf("Check: %v (chain %d)", err, len(chain))
			}
			got, err := AgreementKey(c)
			if err != nil || !got.Equal(pub) {
				t.Fatalf("AgreementKey: %v", err)
			}
			if a, err := AlgorithmOf(got); a != X25519 || err != nil {
				t.Errorf("AlgorithmOf: %v %v", a, err)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	root := newCA(t, "root", nil, P384, past, future)
	inter := newCA(t, "issuing", root, P384, past, future)
	good := inter.leaf(t, "good", x25519(t), past, future)
	bad := inter.leaf(t, "bad", x25519(t), past, future)
	trust := Trust{Roots: pool(root.cert), Intermediates: []*x509.Certificate{inter.cert}}

	if chain, err := Check(good, trust); err != nil || len(chain) != 3 || !chain[2].Equal(root.cert) {
		t.Fatalf("a good certificate: %v", err)
	}
	if _, err := Check(good, Trust{Roots: pool(root.cert)}); err == nil {
		t.Error("checked without its intermediate")
	}
	if _, err := Check(good, Trust{Roots: pool(inter.cert)}); err != nil {
		t.Errorf("trusting the intermediate as a root: %v", err)
	}

	t.Run("revoked by its issuer", func(t *testing.T) {
		tr := trust
		tr.CRLs = []*x509.RevocationList{inter.crl(t, future, bad), root.crl(t, future)}
		if _, err := Check(good, tr); err != nil {
			t.Errorf("good: %v", err)
		}
		_, err := Check(bad, tr)
		if !errors.Is(err, ErrRevoked) || !strings.Contains(err.Error(), `"bad"`) {
			t.Errorf("bad: %v", err)
		}
	})
	t.Run("intermediate revoked by the root", func(t *testing.T) {
		tr := trust
		tr.CRLs = []*x509.RevocationList{root.crl(t, future, inter.cert)}
		if _, err := Check(good, tr); !errors.Is(err, ErrRevoked) || !strings.Contains(err.Error(), `"issuing"`) {
			t.Errorf("%v", err)
		}
	})
	t.Run("stale CRL", func(t *testing.T) {
		tr := trust
		tr.CRLs = []*x509.RevocationList{inter.crl(t, time.Now().Add(-time.Minute))}
		if _, err := Check(good, tr); !errors.Is(err, ErrStaleCRL) {
			t.Errorf("%v", err)
		}
	})
	t.Run("another CA's CRL is ignored", func(t *testing.T) {
		other := newCA(t, "issuing", nil, P384, past, future) // the same name, another key
		tr := trust
		tr.CRLs = []*x509.RevocationList{other.crl(t, future, bad), other.crl(t, time.Now().Add(-time.Minute))}
		if _, err := Check(bad, tr); err != nil {
			t.Errorf("%v", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		old := inter.leaf(t, "old", x25519(t), past.Add(-time.Hour), past)
		if _, err := Check(old, trust); !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), `"old"`) {
			t.Errorf("an expired leaf: %v", err)
		}
		tr := trust
		tr.Now = past.Add(-48 * time.Hour)
		if _, err := Check(good, tr); !errors.Is(err, ErrExpired) {
			t.Errorf("not valid yet: %v", err)
		}
		gone := newCA(t, "gone", root, P256, past.Add(-time.Hour), time.Now().Add(-time.Minute))
		under := gone.leaf(t, "under", x25519(t), past, future)
		tr = Trust{Roots: pool(root.cert), Intermediates: []*x509.Certificate{gone.cert}}
		if _, err := Check(under, tr); !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), `"gone"`) {
			t.Errorf("an expired intermediate: %v", err)
		}
	})
	t.Run("no roots", func(t *testing.T) {
		if _, err := Check(good, Trust{}); err == nil {
			t.Error("no error")
		}
	})
}

func TestAgreementKeyRefuses(t *testing.T) {
	root := newCA(t, "root", nil, P256, past, future)
	if _, err := AgreementKey(root.cert); err == nil || !strings.Contains(err.Error(), "not an X25519 key") {
		t.Errorf("an ECDSA certificate: %v", err)
	}
	pub := x25519(t)
	id, _ := KeyID(pub)
	tmpl := &x509.Certificate{SerialNumber: next(), Subject: pkix.Name{CommonName: "signs?"}, NotBefore: past, NotAfter: future,
		SubjectKeyId: id, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := CreateCertificate(tmpl, root.cert, pub, root.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	if _, err := AgreementKey(c); err == nil || !strings.Contains(err.Error(), "key agreement") {
		t.Errorf("without key agreement: %v", err)
	}
}

func TestCreateCertificateNeedsKeyID(t *testing.T) {
	root := newCA(t, "root", nil, P256, past, future)
	tmpl := &x509.Certificate{SerialNumber: next(), NotBefore: past, NotAfter: future}
	if _, err := CreateCertificate(tmpl, root.cert, x25519(t), root.key); err == nil {
		t.Error("no SubjectKeyId taken")
	}
	p256, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, err := CreateCertificate(tmpl, root.cert, p256.PublicKey(), root.key); !errors.Is(err, ErrWeakKey) {
		t.Errorf("an ECDH P-256 key: %v", err)
	}
}

func TestAlgorithms(t *testing.T) {
	for a := P256; a <= X25519; a++ {
		got, err := ParseAlgorithm(a.String())
		if got != a || err != nil {
			t.Errorf("%s: %v %v", a, got, err)
		}
		if a.Signs() == (a == X25519) {
			t.Errorf("%s signs: %v", a, a.Signs())
		}
	}
	if _, err := ParseAlgorithm("DSA"); err == nil {
		t.Error("DSA read")
	}
	if _, err := NewKey(X25519); err == nil {
		t.Error("an X25519 signing key made")
	}
	if Algorithm(99).String() != "unknown algorithm" {
		t.Error(Algorithm(99).String())
	}
}

func TestPEM(t *testing.T) {
	k, _ := NewKey(P256)
	b, err := KeyPEM(k)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseKey(append([]byte("junk\n"), b...))
	if err != nil || !back.(crypto.Signer).Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(k.Public()) {
		t.Fatalf("ParseKey: %v", err)
	}
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xb, err := KeyPEM(x)
	if err != nil {
		t.Fatal(err)
	}
	if xk, err := ParseKey(xb); err != nil || !xk.(*ecdh.PrivateKey).Equal(x) {
		t.Errorf("an X25519 key: %v", err)
	}
	if _, err := ParseKey([]byte("nothing")); err == nil {
		t.Error("no key read")
	}
	root := newCA(t, "root", nil, P256, past, future)
	certs, err := ParseCerts(CertPEM(root.cert, root.cert))
	if err != nil || len(certs) != 2 {
		t.Errorf("ParseCerts: %v", err)
	}
	if _, err := ParseCerts(b); err == nil {
		t.Error("certificates read from a key")
	}
	crl := root.crl(t, future)
	if l, err := ParseCRL(crl.Raw); err != nil || l.Number.Int64() != 1 {
		t.Errorf("ParseCRL DER: %v", err)
	}
	if _, err := ParseCRL([]byte("nothing")); err == nil {
		t.Error("a CRL read from nothing")
	}
}
