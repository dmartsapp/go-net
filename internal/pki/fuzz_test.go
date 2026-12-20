package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

// The parsers take what others hand over: none may panic, and whatever one
// accepts must encode back to what it read.

func FuzzParseKey(f *testing.F) {
	for _, a := range []Algorithm{P256, P384, Ed25519, MLDSA65} { // RSA is slow to make; its PEM is in the corpus below
		k, err := NewKey(a)
		if err != nil {
			f.Fatal(err)
		}
		b, err := KeyPEM(k)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if b, err := KeyPEM(x); err == nil {
		f.Add(b)
	}
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n"))
	f.Add([]byte("-----BEGIN EC PRIVATE KEY-----\n\n-----END EC PRIVATE KEY-----\n"))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})

	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParseKey(b)
		if err != nil {
			return
		}
		again, err := KeyPEM(k)
		if err != nil {
			t.Fatalf("parsed a %T, but cannot write it: %v", k, err)
		}
		back, err := ParseKey(again)
		if err != nil {
			t.Fatalf("cannot read back what KeyPEM wrote: %v", err)
		}
		eq, ok := k.(interface{ Equal(crypto.PrivateKey) bool })
		if !ok || !eq.Equal(back) {
			t.Fatalf("%T changed on the way through KeyPEM", k)
		}
	})
}

func FuzzParseCerts(f *testing.F) {
	root := newCA(f, "root", nil, P256, past, future)
	inter := newCA(f, "inter", root, Ed25519, past, future)
	f.Add(CertPEM(inter.cert, root.cert))
	f.Add(append([]byte("junk\n"), CertPEM(root.cert)...))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"))

	f.Fuzz(func(t *testing.T, b []byte) {
		certs, err := ParseCerts(b)
		if err != nil {
			return
		}
		back, err := ParseCerts(CertPEM(certs...))
		if err != nil || len(back) != len(certs) {
			t.Fatalf("cannot read back what CertPEM wrote: %d of %d, %v", len(back), len(certs), err)
		}
		for i := range certs {
			if !bytes.Equal(back[i].Raw, certs[i].Raw) {
				t.Fatalf("certificate %d changed on the way through CertPEM", i)
			}
		}
	})
}

func FuzzParseCRL(f *testing.F) {
	root := newCA(f, "root", nil, P256, past, future)
	l := root.crl(f, future, root.leaf(f, "a", x25519(f), past, future))
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: l.Raw}))
	f.Add(l.Raw)
	f.Add([]byte("-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n"))

	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := ParseCRL(b)
		if err != nil {
			return
		}
		if _, err := x509.ParseRevocationList(l.Raw); err != nil {
			t.Fatalf("accepted a CRL whose own bytes do not parse: %v", err)
		}
	})
}

// FuzzCheck hands Check and AgreementKey any certificate and any CRL against
// a fixed root: they may refuse, never panic, and never pass a certificate
// the root did not sign.
func FuzzCheck(f *testing.F) {
	root := newCA(f, "root", nil, P256, past, future)
	inter := newCA(f, "inter", root, P384, past, future)
	leaf := inter.leaf(f, "peer", x25519(f), past, future)
	l := inter.crl(f, future, leaf)
	f.Add(leaf.Raw, l.Raw)
	f.Add(inter.cert.Raw, []byte{})
	f.Add([]byte{0x30, 0x00}, []byte{0x30, 0x00})

	roots := pool(root.cert)
	f.Fuzz(func(t *testing.T, der, crl []byte) {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		trust := Trust{Roots: roots, Intermediates: []*x509.Certificate{inter.cert}, Now: time.Now()}
		if l, err := x509.ParseRevocationList(crl); err == nil {
			trust.CRLs = []*x509.RevocationList{l}
		}
		chain, err := Check(c, trust)
		if err == nil {
			if len(chain) == 0 || !chain[len(chain)-1].Equal(root.cert) || !chain[0].Equal(c) {
				t.Fatal("passed, with a chain that does not run from the certificate to the root")
			}
		}
		_, _ = AgreementKey(c)
	})
}
