package ca

import (
	"crypto/x509"
	"testing"
)

// The CA takes requests, names and certificates from others: none may make
// it panic, and nothing it signs or passes may break its own rules.

// fuzzCAs is a root and an intermediate limited to example.test and
// 10.0.0.0/8, for the fuzz tests.
func fuzzCAs(f *testing.F) (root, inter *Authority) {
	root = must(NewRoot("fuzz root"))
	inter = must(root.NewIntermediate("fuzz issuing", Permit("example.test", "10.0.0.0/8")))
	return root, inter
}

func FuzzSign(f *testing.F) {
	root, inter := fuzzCAs(f)
	key := must(NewKey())
	f.Add(must(NewRequest(key, "api.example.test", Also("10.1.2.3"))), false)
	f.Add(must(NewRequest(key, "Alice Smith", Also("alice@example.test"))), false)
	f.Add(must(NewRequest(key, "evil.other.test")), false) // outside Permit: refused
	f.Add(must(NewRequest(key, "sub.example.test")), true)
	f.Add([]byte("-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n"), false)

	f.Fuzz(func(t *testing.T, req []byte, asCA bool) {
		opts := []Option{}
		if asCA {
			opts = append(opts, AsCA)
		}
		c, err := inter.Sign(req, opts...)
		if err != nil {
			return
		}
		if err := root.Check(c.Leaf, c.Chain...); err != nil {
			t.Fatalf("Sign returned a certificate its own root refuses: %v", err)
		}
		if asCA != c.Leaf.IsCA {
			t.Fatalf("asked for a CA: %v, got one: %v", asCA, c.Leaf.IsCA)
		}
	})
}

func FuzzIssueNames(f *testing.F) {
	root, inter := fuzzCAs(f)
	f.Add("api.example.test", "10.0.0.1")
	f.Add("example.test", "*.example.test")
	f.Add("bob@example.test", "https://example.test/x")
	f.Add("other.test", "")
	f.Add("", "::1")
	f.Add("Alice Smith", "spiffe://example.test/a")

	f.Fuzz(func(t *testing.T, name, also string) {
		c, err := inter.Issue(name, Also(also))
		if err != nil {
			return
		}
		if err := root.CheckCert(c); err != nil {
			t.Fatalf("Issue(%q, Also(%q)) returned a certificate its own root refuses: %v", name, also, err)
		}
	})
}

func FuzzPermit(f *testing.F) {
	root, _ := fuzzCAs(f)
	f.Add("example.test", "10.0.0.0/8")
	f.Add(".example.test", "fd00::/8")
	f.Add("@example.test", "")
	f.Add("", "300.0.0.0/8")

	f.Fuzz(func(t *testing.T, a, b string) {
		ca, err := root.NewIntermediate("fuzz", Permit(a, b))
		if err != nil {
			return
		}
		if err := root.Check(ca.Cert); err != nil {
			t.Fatalf("Permit(%q, %q): an intermediate its own root refuses: %v", a, b, err)
		}
	})
}

// FuzzCheckCert hands both CheckCerts any certificate, with every option.
func FuzzCheckCert(f *testing.F) {
	root, inter := fuzzCAs(f)
	ok := must(inter.Issue("api.example.test"))
	f.Add(ok.Leaf.Raw, "api.example.test")
	f.Add(inter.Cert.Raw, "")
	f.Add(must(NewRoot("stranger")).Cert.Raw, "10.0.0.1")
	f.Add([]byte{0x30, 0x00}, "")

	crl := must(ParseCRL(must(inter.CRL())))
	f.Fuzz(func(t *testing.T, der []byte, host string) {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		opts := []CheckOption{CRL(crl), Usage(x509.ExtKeyUsageServerAuth)}
		if host != "" {
			opts = append(opts, Host(host))
		}
		errA := root.CheckCert(&Cert{Leaf: c, Chain: []*x509.Certificate{inter.Cert}}, opts...)
		errB := CheckCert(c, root.Pool(), append(opts, Intermediates(inter.Cert))...)
		if (errA == nil) != (errB == nil) {
			t.Fatalf("the CA's check and the receiver's disagree: %v / %v", errA, errB)
		}
		if errA == nil && c.CheckSignatureFrom(inter.Cert) != nil && c.CheckSignatureFrom(root.Cert) != nil && !c.Equal(root.Cert) {
			t.Fatal("passed a certificate neither CA signed")
		}
		_ = root.Check(c) // the chain-less path, ErrIncompleteChain included
	})
}

func FuzzParse(f *testing.F) {
	root, _ := fuzzCAs(f)
	f.Add(must(KeyPEM(must(NewKey()))))
	f.Add(CertPEM(root.Cert))
	f.Add(must(root.CRL()))
	f.Add([]byte("P384"))

	f.Fuzz(func(t *testing.T, b []byte) {
		if k, err := ParseKey(b); err == nil && k == nil {
			t.Fatal("ParseKey: no key and no error")
		}
		if cs, err := ParseCerts(b); err == nil && len(cs) == 0 {
			t.Fatal("ParseCerts: no certificate and no error")
		}
		if l, err := ParseCRL(b); err == nil && l == nil {
			t.Fatal("ParseCRL: no list and no error")
		}
		if a, err := ParseAlgorithm(string(b)); err == nil {
			if back, err := ParseAlgorithm(a.String()); err != nil || back != a {
				t.Fatalf("ParseAlgorithm(%q) = %v, which does not read back", b, a)
			}
		}
	})
}
