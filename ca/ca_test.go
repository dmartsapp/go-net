package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// must is v, or a panic - which fails the test, with err - if err is set.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// handshake runs TLS between a server and a client config, the client asking
// for name; it returns the client's error, or the server's.
func handshake(t *testing.T, server, client *tls.Config, name string) error {
	t.Helper()
	// Loopback TCP, not net.Pipe: a pipe has no buffer, so a client that
	// rejects a large (ML-DSA) certificate flight and writes its alert
	// deadlocks against the server still writing that flight.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	client = client.Clone()
	client.ServerName = name
	errc := make(chan error, 1)
	go func() {
		a, err := l.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer func() { _ = a.Close() }()
		_ = a.SetDeadline(time.Now().Add(20 * time.Second))
		s := tls.Server(a, server)
		err = s.Handshake()
		if err == nil {
			_, err = s.Write([]byte("x"))
		}
		errc <- err
	}()
	b, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	_ = b.SetDeadline(time.Now().Add(20 * time.Second))
	c := tls.Client(b, client)
	err = c.Handshake()
	if err == nil {
		_, err = io.ReadFull(c, make([]byte, 1))
	}
	_ = b.Close()
	if serr := <-errc; err == nil {
		err = serr
	}
	return err
}

func TestDefaults(t *testing.T) {
	root := must(NewRoot("test root"))
	inter := must(root.NewIntermediate("test issuing"))
	cert := must(inter.Issue("api.test", Also("10.0.0.5", "ops@test", "spiffe://test/api")))

	for _, c := range []struct {
		cert *x509.Certificate
		alg  Algorithm
		life time.Duration
	}{{root.Cert, P384, RootLife}, {inter.Cert, P384, IntermediateLife}, {cert.Leaf, P256, CertLife}} {
		if a, _ := AlgorithmOf(c.cert.PublicKey); a != c.alg {
			t.Errorf("%s: %s, want %s", c.cert.Subject.CommonName, a, c.alg)
		}
		if got := c.cert.NotAfter.Sub(c.cert.NotBefore) - time.Hour; got < c.life-time.Minute || got > c.life+time.Minute {
			t.Errorf("%s: valid %s, want %s", c.cert.Subject.CommonName, got, c.life)
		}
		if len(c.cert.SubjectKeyId) != 20 || c.cert.SerialNumber.Sign() <= 0 || c.cert.SerialNumber.BitLen() < 64 {
			t.Errorf("%s: key ID %x, serial %s", c.cert.Subject.CommonName, c.cert.SubjectKeyId, c.cert.SerialNumber)
		}
	}
	if root.Cert.MaxPathLen != 1 || !inter.Cert.MaxPathLenZero || !inter.Cert.IsCA || cert.Leaf.IsCA {
		t.Errorf("path lengths: root %d, intermediate %d/%v", root.Cert.MaxPathLen, inter.Cert.MaxPathLen, inter.Cert.MaxPathLenZero)
	}
	if root.Cert.SignatureAlgorithm != x509.ECDSAWithSHA384 || cert.Leaf.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Errorf("signatures: %s, %s", root.Cert.SignatureAlgorithm, cert.Leaf.SignatureAlgorithm)
	}
	l := cert.Leaf
	if l.Subject.CommonName != "api.test" || !slices.Equal(l.DNSNames, []string{"api.test"}) || len(l.IPAddresses) != 1 || l.IPAddresses[0].String() != "10.0.0.5" ||
		!slices.Equal(l.EmailAddresses, []string{"ops@test"}) || len(l.URIs) != 1 || l.URIs[0].String() != "spiffe://test/api" {
		t.Errorf("names: %s %v %v %v %v", l.Subject.CommonName, l.DNSNames, l.IPAddresses, l.EmailAddresses, l.URIs)
	}
	if !slices.Equal(l.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) || l.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("usages: %v %v", l.ExtKeyUsage, l.KeyUsage)
	}
	if !slices.Equal(l.AuthorityKeyId, inter.Cert.SubjectKeyId) {
		t.Error("the authority key ID is not the issuer's key ID")
	}
	if len(cert.Chain) != 2 || cert.Root() != root.Cert || inter.Root() != root.Cert {
		t.Error("chains")
	}
	if err := inter.Check(cert.Leaf); err != nil {
		t.Error(err)
	}
	if err := root.Check(cert.Leaf, inter.Cert); err != nil {
		t.Error(err)
	}
	if k := must(NewKey()); k.Public().(*ecdsa.PublicKey).Curve != elliptic.P256() {
		t.Error("NewKey: not P-256")
	}
}

// Every algorithm, as root, intermediate and end certificate, then mutual
// TLS with it.
func TestEveryAlgorithm(t *testing.T) {
	for _, a := range []Algorithm{P256, P384, P521, Ed25519, MLDSA65, MLDSA87, RSA4096} {
		t.Run(strings.ReplaceAll(a.String(), " ", "_"), func(t *testing.T) {
			if a == RSA4096 && testing.Short() {
				t.Skip("RSA-4096 keys are slow to make")
			}
			root := must(NewRoot("root", Key(a)))
			inter := must(root.NewIntermediate("inter", Key(a)))
			srv := must(inter.Issue("srv.test", Key(a)))
			cli := must(inter.Issue("cli.test", Key(a), ClientOnly))
			for _, c := range []*x509.Certificate{root.Cert, inter.Cert, srv.Leaf} {
				if got, _ := AlgorithmOf(c.PublicKey); got != a {
					t.Errorf("%s: %s", c.Subject.CommonName, got)
				}
			}
			if a == RSA4096 && (srv.Leaf.SignatureAlgorithm != x509.SHA384WithRSA || srv.Leaf.KeyUsage&x509.KeyUsageKeyEncipherment == 0) {
				t.Errorf("RSA: %s %v", srv.Leaf.SignatureAlgorithm, srv.Leaf.KeyUsage)
			}
			if err := handshake(t, srv.MutualTLS(), cli.ClientTLS(), "srv.test"); err != nil {
				t.Errorf("mutual TLS: %v", err)
			}
			if err := handshake(t, srv.ServerTLS(), cli.ClientTLS(), "other.test"); err == nil {
				t.Error("a name the certificate is not for")
			}
			// A client-only certificate cannot serve.
			if err := handshake(t, cli.ServerTLS(), srv.ClientTLS(), "cli.test"); err == nil {
				t.Error("served with a client-only certificate")
			}
			crl := must(inter.CRL())
			block, _ := pem.Decode(crl)
			rl := must(x509.ParseRevocationList(block.Bytes))
			if err := rl.CheckSignatureFrom(inter.Cert); err != nil {
				t.Errorf("CRL: %v", err)
			}
		})
	}
}

func TestNames(t *testing.T) {
	root := must(NewRoot("root"))
	for _, good := range []string{"a.test", "*.a.test", "x_y.internal", "alice", "API.Test."} {
		if _, err := root.Issue(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	if c := must(root.Issue("API.Test.")); c.Leaf.DNSNames[0] != "api.test" {
		t.Errorf("not lower-cased: %v", c.Leaf.DNSNames)
	}
	for _, bad := range []string{"", "-a.test", "a..test", "*.test", "a.*.test", "a b", "x@", "://", "fe80::1%eth0", strings.Repeat("a", 64) + ".test"} {
		if _, err := root.Issue(bad); err == nil {
			t.Errorf("%q: issued", bad)
		}
	}
}

func TestPermit(t *testing.T) {
	root := must(NewRoot("root", Permit("dmarts.app", "10.0.0.0/8", "@dmarts.app")))
	if !root.Cert.PermittedDNSDomainsCritical || len(root.Cert.PermittedIPRanges) != 1 {
		t.Fatalf("constraints not written: %+v", root.Cert.PermittedDNSDomains)
	}
	inter := must(root.NewIntermediate("inter"))
	for _, ok := range []string{"dmarts.app", "api.dmarts.app", "10.1.2.3", "ops@dmarts.app"} {
		if _, err := inter.Issue(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, no := range []string{"evil.com", "dmarts.app.evil.com", "192.168.1.1", "ops@evil.com"} {
		if _, err := inter.Issue(no); err == nil {
			t.Errorf("%s: issued outside the permitted names", no)
		}
	}
	if _, err := inter.Issue("api.dmarts.app", Also("evil.com")); err == nil {
		t.Error("one name outside: issued")
	}
	// An intermediate narrows its root.
	narrow := must(root.NewIntermediate("narrow", Permit("api.dmarts.app")))
	if _, err := narrow.Issue("db.dmarts.app"); err == nil {
		t.Error("the narrower intermediate issued outside its own names")
	}
	if _, err := narrow.Issue("v1.api.dmarts.app"); err != nil {
		t.Error(err)
	}
	// Path lengths: an intermediate signs end certificates only.
	if _, err := inter.NewIntermediate("deeper"); err == nil {
		t.Error("an intermediate under an intermediate with path length 0")
	}
	if _, err := root.Issue("x", Valid(time.Hour)); err == nil {
		t.Error("a name outside the root's own constraints, from the root")
	}
	if _, err := NewRoot("bad", Permit("not a domain!")); err == nil {
		t.Error("a bad Permit")
	}
}

func TestSignRequests(t *testing.T) {
	root := must(NewRoot("root"))
	inter := must(root.NewIntermediate("inter"))
	key := must(NewKey(Key(Ed25519)))
	csr := must(NewRequest(key, "api.test", Also("10.0.0.9"), Subject(pkix.Name{Organization: []string{"dmarts"}})))
	c := must(inter.Sign(csr))
	if c.Key != nil || c.Leaf.Subject.CommonName != "api.test" || c.Leaf.Subject.Organization[0] != "dmarts" || len(c.Leaf.IPAddresses) != 1 {
		t.Errorf("signed %+v", c.Leaf.Subject)
	}
	if _, err := c.TLS(); !errors.Is(err, errNoKey) {
		t.Error("TLS without a key")
	}
	if !c.Leaf.PublicKey.(ed25519.PublicKey).Equal(key.Public()) {
		t.Error("not the request's key")
	}
	// DER works as well as PEM.
	block, _ := pem.Decode(csr)
	must(inter.Sign(block.Bytes, ServerOnly, Valid(24*time.Hour)))

	// A request's extensions are ignored: it cannot make itself a CA.
	caReq := must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "sneaky.test"},
		ExtraExtensions: []pkix.Extension{{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}},
	}, key))
	if s := must(inter.Sign(caReq)); s.Leaf.IsCA || s.Leaf.BasicConstraintsValid && s.Leaf.IsCA {
		t.Error("a request made itself a CA")
	}

	// Weak keys are refused.
	rsa2048 := must(rsa.GenerateKey(rand.Reader, 2048))
	p224 := must(ecdsa.GenerateKey(elliptic.P224(), rand.Reader))
	for name, k := range map[string]any{"RSA-2048": rsa2048, "P-224": p224} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "weak.test"}}, k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inter.Sign(der); !errors.Is(err, ErrWeakKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A request whose signature does not match is refused.
	bad := slices.Clone(block.Bytes)
	bad[len(bad)-3] ^= 0xff
	if _, err := inter.Sign(bad); err == nil {
		t.Error("a tampered request")
	}
	if _, err := inter.Sign(CertPEM(root.Cert)); err == nil {
		t.Error("a certificate as a request")
	}

	// A person's name as the common name, an email address as the name.
	pkey := must(NewKey())
	preq := must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alice Smith"}, EmailAddresses: []string{"alice@test"}}, pkey))
	if p := must(inter.Sign(preq, ClientOnly)); p.Leaf.Subject.CommonName != "Alice Smith" || len(p.Leaf.DNSNames) != 0 || p.Leaf.EmailAddresses[0] != "alice@test" {
		t.Errorf("a person: %q %v %v", p.Leaf.Subject.CommonName, p.Leaf.DNSNames, p.Leaf.EmailAddresses)
	}
	nameless := must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alice Smith"}}, pkey))
	if _, err := inter.Sign(nameless); err == nil {
		t.Error("signed a request with no name")
	}

	// An intermediate from a request, its key elsewhere; root's path length
	// 1 allows it, and it issues.
	ikey := must(NewKey(Key(P384)))
	ireq := must(NewRequest(ikey, "remote issuing"))
	ic := must(root.Sign(ireq, AsCA))
	if !ic.Leaf.IsCA || !ic.Leaf.MaxPathLenZero {
		t.Fatalf("not an intermediate: %v %d", ic.Leaf.IsCA, ic.Leaf.MaxPathLen)
	}
	remote := &Authority{Cert: ic.Leaf, Key: ikey, Chain: ic.Chain}
	leaf := must(remote.Issue("far.test"))
	if err := root.Check(leaf.Leaf, ic.Leaf); err != nil {
		t.Error(err)
	}
	if _, err := remote.Sign(ireq, AsCA); err == nil {
		t.Error("an intermediate of path length 0 signed a CA")
	}
	if _, err := root.Sign(ireq, AsCA, MaxPathLen(1)); err == nil {
		t.Error("a CA as long as its root's path length")
	}
}

func TestLifetimes(t *testing.T) {
	root := must(NewRoot("root", Valid(48*time.Hour)))
	c := must(root.Issue("long.test", Valid(100*365*24*time.Hour)))
	if !c.Leaf.NotAfter.Equal(root.Cert.NotAfter) {
		t.Errorf("outlives its issuer: %s > %s", c.Leaf.NotAfter, root.Cert.NotAfter)
	}
	short := must(root.Issue("short.test", Valid(time.Hour)))
	if d := time.Until(short.Leaf.NotAfter); d > time.Hour || d < 59*time.Minute {
		t.Errorf("an hour: %s", d)
	}
}

func TestRevokeCRLSaveLoad(t *testing.T) {
	dir := t.TempDir()
	root := must(NewRoot("root"))
	inter := must(root.NewIntermediate("inter"))
	a := must(inter.Issue("a.test"))
	b := must(inter.Issue("b.test"))
	if err := inter.Revoke(a.Leaf.SerialNumber); err != nil {
		t.Fatal(err)
	}
	_ = inter.Revoke(a.Leaf.SerialNumber) // twice: once
	if err := inter.Check(a.Leaf); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked: %v", err)
	}
	if err := inter.Check(b.Leaf); err != nil {
		t.Errorf("not revoked: %v", err)
	}
	if err := inter.Revoke(big.NewInt(0)); err == nil {
		t.Error("serial 0")
	}
	crl := must(inter.CRL(Valid(time.Hour)))
	block, _ := pem.Decode(crl)
	rl := must(x509.ParseRevocationList(block.Bytes))
	if len(rl.RevokedCertificateEntries) != 1 || rl.RevokedCertificateEntries[0].SerialNumber.Cmp(a.Leaf.SerialNumber) != 0 || rl.Number.Int64() != 1 || time.Until(rl.NextUpdate) > time.Hour {
		t.Errorf("CRL: %+v", rl)
	}

	// A key saved over an older, open file is still its owner's only.
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := inter.Save(dir); err != nil {
		t.Fatal(err)
	}
	for f, mode := range map[string]os.FileMode{"ca.key": 0o600, "ca.crt": 0o644, "crl.pem": 0o644} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != mode { // Windows has no such modes
			t.Errorf("%s: %v, want %v", f, st.Mode().Perm(), mode)
		}
	}
	back := must(Load(dir))
	if !back.Cert.Equal(inter.Cert) || len(back.Chain) != 1 || !back.IsRevoked(a.Leaf.SerialNumber) || back.IsRevoked(b.Leaf.SerialNumber) {
		t.Error("loaded: not the same CA, or the revocations lost")
	}
	crl2 := must(back.CRL())
	block, _ = pem.Decode(crl2)
	if rl2 := must(x509.ParseRevocationList(block.Bytes)); rl2.Number.Int64() <= rl.Number.Int64() {
		t.Errorf("CRL numbers do not go up: %d then %d", rl.Number, rl2.Number)
	}
	if _, err := back.Issue("after.test"); err != nil {
		t.Error(err)
	}

	// A key that is not the certificate's.
	other := must(NewRoot("other"))
	_, okey, _ := other.PEM()
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), okey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("loaded a CA with another's key")
	}

	// End certificates.
	if err := a.Save(dir, "a"); err != nil {
		t.Fatal(err)
	}
	ca := must(LoadCert(dir, "a"))
	if !ca.Leaf.Equal(a.Leaf) || ca.Key == nil || len(ca.Chain) != 2 {
		t.Error("LoadCert")
	}
	if err := handshake(t, ca.ServerTLS(), b.ClientTLS(), "a.test"); err != nil {
		t.Errorf("a loaded certificate serves: %v", err)
	}
}

func TestKeysAndPEM(t *testing.T) {
	for _, a := range []Algorithm{P256, P521, Ed25519, MLDSA87} {
		k := must(NewKey(Key(a)))
		p := must(KeyPEM(k))
		if !strings.HasPrefix(string(p), "-----BEGIN PRIVATE KEY-----") {
			t.Errorf("%s: %s", a, p[:30])
		}
		back := must(ParseKey(p))
		if got, _ := AlgorithmOf(back.Public()); got != a {
			t.Errorf("%s came back as %s", a, got)
		}
	}
	// The older forms openssl writes.
	ec := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	der := must(x509.MarshalECPrivateKey(ec))
	if _, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})); err != nil {
		t.Error(err)
	}
	weak := must(rsa.GenerateKey(rand.Reader, 2048))
	if _, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(weak)})); !errors.Is(err, ErrWeakKey) {
		t.Errorf("a weak key: %v", err)
	}
	if _, err := ParseKey([]byte("nothing")); err == nil {
		t.Error("no key")
	}
	if _, err := ParseCerts([]byte("nothing")); err == nil {
		t.Error("no certificate")
	}
	if _, err := NewKey(Key(Algorithm(99))); err == nil {
		t.Error("an unknown algorithm")
	}
	if Algorithm(99).String() != "unknown algorithm" || MLDSA65.String() != "ML-DSA-65" {
		t.Error("names")
	}
}

func TestParseAlgorithm(t *testing.T) {
	for in, want := range map[string]Algorithm{
		"P256": P256, "p-384": P384, "ECDSA P-521": P521, "ed25519": Ed25519,
		"MLDSA65": MLDSA65, "ML-DSA-87": MLDSA87, "ml_dsa_65": MLDSA65, "RSA4096": RSA4096, "rsa-4096": RSA4096,
	} {
		if got, err := ParseAlgorithm(in); err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", in, got, err, want)
		}
	}
	for _, a := range []Algorithm{P256, P384, P521, Ed25519, MLDSA65, MLDSA87, RSA4096} {
		if got, err := ParseAlgorithm(a.String()); err != nil || got != a {
			t.Errorf("%s does not read back: %v %v", a, got, err)
		}
	}
	for _, in := range []string{"", "RSA2048", "P224", "ML-DSA-44", "secp256k1"} {
		if _, err := ParseAlgorithm(in); err == nil {
			t.Errorf("%q read as an algorithm", in)
		}
	}
}

// opaque is a key the package cannot see into, as an HSM's or a KMS's is.
type opaque struct{ crypto.Signer }

func TestSignerKey(t *testing.T) {
	root := must(NewRoot("hsm root"))
	hsm := &Authority{Cert: root.Cert, Key: opaque{root.Key}}
	cert := must(hsm.Issue("api.test"))
	if err := root.Check(cert.Leaf); err != nil {
		t.Error(err)
	}
	crl := must(hsm.CRL())
	block, _ := pem.Decode(crl)
	if err := must(x509.ParseRevocationList(block.Bytes)).CheckSignatureFrom(root.Cert); err != nil {
		t.Error(err)
	}
}
