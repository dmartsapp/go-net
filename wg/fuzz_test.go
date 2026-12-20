package wg

import (
	"crypto/x509"
	"net/netip"
	"testing"
	"time"
)

func FuzzParseKey(f *testing.F) {
	k, err := NewKey()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(k.String())
	f.Add(k.Public().String())
	f.Add("")
	f.Add("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	f.Add("not base64!")

	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseKey(s)
		if err != nil {
			return
		}
		back, err := ParseKey(k.String())
		if err != nil || back != k {
			t.Fatalf("ParseKey(%q) does not read back from its String: %v", s, err)
		}
		_ = k.Public() // any 32 bytes are a private key: must not panic
		if k.ECDH() == nil {
			t.Fatal("ECDH: every 32 bytes are an X25519 public key")
		}
	})
}

// FuzzCheckCert hands CheckCert any certificate: it may refuse, never panic,
// and what it passes must name a key and only single addresses.
func FuzzCheckCert(f *testing.F) {
	root := mkCA(f, "root", nil)
	inter := mkCA(f, "peers", root)
	end := time.Now().Add(time.Hour)
	f.Add(inter.peer(f, "peer-a", newTestKey(f), end, "10.9.0.2", "fd09::2").Raw)
	f.Add(inter.cert.Raw)
	f.Add([]byte{0x30, 0x00})

	roots := poolOf(root.cert)
	lists := CRL(inter.crl(f, end))
	f.Fuzz(func(t *testing.T, der []byte) {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		got, err := CheckCert(c, roots, Intermediates(inter.cert), lists)
		if err != nil {
			return
		}
		if got.Key.IsZero() && c.CheckSignatureFrom(inter.cert) != nil {
			t.Fatal("passed a certificate the CA did not sign")
		}
		for _, p := range got.Allowed {
			if p.Bits() != p.Addr().BitLen() || p != netip.PrefixFrom(p.Addr(), p.Bits()) {
				t.Fatalf("an allowed address that is not a single host: %v", p)
			}
		}
	})
}
