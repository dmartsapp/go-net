package ca

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// pki3 is a root, an intermediate under it and a certificate from the
// intermediate, with a second certificate to revoke.
type pki3 struct {
	root, inter *Authority
	leaf, other *Cert
}

func newPKI3(t *testing.T) pki3 {
	t.Helper()
	root := must(NewRoot("root"))
	inter := must(root.NewIntermediate("inter"))
	return pki3{root: root, inter: inter, leaf: must(inter.Issue("leaf.test")), other: must(inter.Issue("other.test"))}
}

// parsed is the CRL a makes now.
func parsed(t *testing.T, a *Authority) *x509.RevocationList {
	t.Helper()
	return must(ParseCRL(must(a.CRL())))
}

// staleCRL is a CRL by a whose next update has passed.
func staleCRL(t *testing.T, a *Authority) *x509.RevocationList {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(99), ThisUpdate: time.Now().Add(-2 * time.Hour), NextUpdate: time.Now().Add(-time.Hour),
	}, a.Cert, a.Key)
	if err != nil {
		t.Fatal(err)
	}
	return must(x509.ParseRevocationList(der))
}

func TestCheckCert(t *testing.T) {
	p := newPKI3(t)
	roots := p.root.Pool()
	via := Intermediates(p.inter.Cert)

	if err := CheckCert(p.leaf.Leaf, roots, via); err != nil {
		t.Fatalf("no CRLs: %v", err)
	}
	if err := CheckCert(p.leaf.Leaf, roots); err == nil {
		t.Error("checked without its intermediate")
	}
	if err := CheckCert(p.leaf.Leaf, must(NewRoot("another root")).Pool(), via); err == nil {
		t.Error("checked against another root")
	}

	// The intermediate revokes one of its certificates.
	_ = p.inter.Revoke(p.other.Leaf.SerialNumber)
	lists := CRL(parsed(t, p.inter), parsed(t, p.root))
	if err := CheckCert(p.leaf.Leaf, roots, via, lists); err != nil {
		t.Errorf("not revoked: %v", err)
	}
	if err := CheckCert(p.other.Leaf, roots, via, lists); !errors.Is(err, ErrRevoked) || !strings.HasPrefix(err.Error(), "ca: ") {
		t.Errorf("revoked by its issuer: %v", err)
	}

	// The root revokes the intermediate: everything under it is refused (#8).
	_ = p.root.Revoke(p.inter.Cert.SerialNumber)
	lists = CRL(parsed(t, p.inter), parsed(t, p.root))
	if err := CheckCert(p.leaf.Leaf, roots, via, lists); !errors.Is(err, ErrRevoked) {
		t.Errorf("under a revoked intermediate: %v", err)
	}
	if err := CheckCert(p.inter.Cert, roots, lists); !errors.Is(err, ErrRevoked) {
		t.Errorf("the revoked intermediate: %v", err)
	}
	// Options add up.
	if err := CheckCert(p.leaf.Leaf, roots, via, CRL(parsed(t, p.inter)), CRL(parsed(t, p.root))); !errors.Is(err, ErrRevoked) {
		t.Errorf("CRLs given in two options: %v", err)
	}

	// Another CA's list is ignored, even one revoking the same serial.
	stranger := must(NewRoot("stranger"))
	_ = stranger.Revoke(p.leaf.Leaf.SerialNumber)
	q := newPKI3(t)
	if err := CheckCert(q.leaf.Leaf, q.root.Pool(), Intermediates(q.inter.Cert), CRL(parsed(t, stranger)), nil); err != nil {
		t.Errorf("another CA's CRL: %v", err)
	}

	if err := CheckCert(q.leaf.Leaf, q.root.Pool(), Intermediates(q.inter.Cert), CRL(staleCRL(t, q.inter))); !errors.Is(err, ErrStaleCRL) {
		t.Errorf("an out-of-date CRL: %v", err)
	}

	key := must(NewKey())
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "old.test"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
	}, q.inter.Cert, key.Public(), q.inter.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCert(must(x509.ParseCertificate(der)), q.root.Pool(), Intermediates(q.inter.Cert)); !errors.Is(err, ErrExpired) {
		t.Errorf("expired: %v", err)
	}

	if err := CheckCert(nil, roots); err == nil {
		t.Error("nil certificate")
	}
	if err := CheckCert(p.leaf.Leaf, nil); err == nil {
		t.Error("nil roots")
	}
}

func TestParseCRL(t *testing.T) {
	root := must(NewRoot("root"))
	c := must(root.Issue("a.test"))
	_ = root.Revoke(c.Leaf.SerialNumber)
	p := must(root.CRL())
	l := must(ParseCRL(append(must(KeyPEM(must(NewKey()))), p...))) // other blocks skipped
	if len(l.RevokedCertificateEntries) != 1 || l.CheckSignatureFrom(root.Cert) != nil {
		t.Errorf("PEM: %+v", l.RevokedCertificateEntries)
	}
	block, _ := pem.Decode(p)
	if _, err := ParseCRL(block.Bytes); err != nil {
		t.Errorf("DER: %v", err)
	}
	for _, bad := range [][]byte{nil, []byte("not a CRL"), CertPEM(root.Cert)} {
		if _, err := ParseCRL(bad); err == nil || !strings.HasPrefix(err.Error(), "ca: ") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// connect runs a TLS handshake between server and client configs over
// loopback and returns the client's view of the connection and both sides'
// errors, joined: the side that refused has the reason.
func connect(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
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
	cerr := c.Handshake()
	if cerr == nil {
		// Reading takes in the server's session ticket (TLS 1.3), and the
		// server's alert if it refused the client.
		_, cerr = io.ReadFull(c, make([]byte, 1))
	}
	state := c.ConnectionState()
	_ = b.Close()
	return state, errors.Join(<-errc, cerr)
}

func TestRevocationsTLS(t *testing.T) {
	p := newPKI3(t)
	server := must(p.inter.Issue("127.0.0.1"))
	client := must(p.inter.Issue("client-a", ClientOnly))

	var revs Revocations
	srv := server.MutualTLS()
	srv.VerifyConnection = revs.VerifyConnection
	cli := client.MutualTLS()
	cli.ServerName = "127.0.0.1"
	cli.ClientSessionCache = tls.NewLRUClientSessionCache(4)

	// Nothing set: accepted, and a ticket kept for resumption.
	if _, err := connect(t, srv, cli); err != nil {
		t.Fatalf("no lists: %v", err)
	}
	st, err := connect(t, srv, cli)
	if err != nil || !st.DidResume {
		t.Fatalf("second connection: resumed %v, %v", st.DidResume, err)
	}

	// Current lists that name neither: accepted.
	revs.Set(parsed(t, p.inter), parsed(t, p.root))
	if _, err := connect(t, srv, cli); err != nil {
		t.Fatalf("not revoked: %v", err)
	}

	// The root revokes the intermediate; the server sets the new list. The
	// client's session from before is resumed - and refused all the same.
	_ = p.root.Revoke(p.inter.Cert.SerialNumber)
	revs.Set(parsed(t, p.inter), parsed(t, p.root))
	if _, err := connect(t, srv, cli); !errors.Is(err, ErrRevoked) {
		t.Errorf("client under a revoked intermediate: %v", err)
	}
	fresh := cli.Clone()
	fresh.ClientSessionCache = nil
	if _, err := connect(t, srv, fresh); !errors.Is(err, ErrRevoked) {
		t.Errorf("same client, full handshake: %v", err)
	}

	// The client side refuses a server under a revoked intermediate too.
	var clientRevs Revocations
	clientRevs.Set(parsed(t, p.root))
	plain := server.ServerTLS()
	toServer := client.ClientTLS()
	toServer.ServerName = "127.0.0.1"
	toServer.VerifyConnection = clientRevs.VerifyConnection
	if _, err := connect(t, plain, toServer); !errors.Is(err, ErrRevoked) {
		t.Errorf("server under a revoked intermediate: %v", err)
	}

	// Set with nothing clears the lists.
	revs.Set()
	if _, err := connect(t, srv, fresh); err != nil {
		t.Errorf("cleared: %v", err)
	}

	// An out-of-date list refuses.
	revs.Set(staleCRL(t, p.inter))
	if _, err := connect(t, srv, fresh); !errors.Is(err, ErrStaleCRL) {
		t.Errorf("out-of-date list: %v", err)
	}
}

func TestRevocationsUnverified(t *testing.T) {
	p := newPKI3(t)
	server := must(p.inter.Issue("127.0.0.1"))
	client := must(p.inter.Issue("client-a", ClientOnly))
	var revs Revocations
	revs.Set(parsed(t, p.inter))

	// The server asks for a certificate but does not verify it.
	srv := server.ServerTLS()
	srv.ClientAuth = tls.RequireAnyClientCert
	srv.VerifyConnection = revs.VerifyConnection
	cli := client.ClientTLS()
	cli.ServerName = "127.0.0.1"
	if _, err := connect(t, srv, cli); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Errorf("unverified client certificate: %v", err)
	}

	// A client that shows none, to a server that does not require one.
	srv.ClientAuth = tls.VerifyClientCertIfGiven
	srv.ClientCAs = p.root.Pool()
	anon := cli.Clone()
	anon.Certificates = nil
	if _, err := connect(t, srv, anon); err != nil {
		t.Errorf("no client certificate: %v", err)
	}
}

func TestRevocationsSetNil(t *testing.T) {
	var revs Revocations
	revs.Set(nil, nil)
	revs.mu.RLock()
	defer revs.mu.RUnlock()
	if len(revs.lists) != 0 {
		t.Errorf("nil lists kept: %d", len(revs.lists))
	}
}

// expiredCA is a CA certificate under parent that ended an hour ago, with
// its key, and a certificate it issued that is itself still valid.
func expiredCA(t *testing.T, parent *Authority) (*Authority, *x509.Certificate) {
	t.Helper()
	key := must(NewKey())
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(4242), Subject: pkix.Name{CommonName: "old issuing CA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, parent.Cert, key.Public(), parent.Key)
	if err != nil {
		t.Fatal(err)
	}
	old := &Authority{Cert: must(x509.ParseCertificate(der)), Key: key, Chain: []*x509.Certificate{parent.Cert}}
	der, err = x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(4243), Subject: pkix.Name{CommonName: "under-old.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, old.Cert, must(NewKey()).Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return old, must(x509.ParseCertificate(der))
}

func TestAuthorityCheckCert(t *testing.T) {
	p := newPKI3(t)
	if err := p.root.CheckCert(p.leaf); err != nil {
		t.Fatalf("a Cert with its chain: %v", err)
	}
	if err := p.inter.CheckCert(p.leaf); err != nil {
		t.Fatalf("checked by its own issuer: %v", err)
	}

	// The intermediate revokes the leaf: the root knows only with its list.
	_ = p.inter.Revoke(p.leaf.Leaf.SerialNumber)
	interList := parsed(t, p.inter)
	if err := p.root.CheckCert(p.leaf); err != nil {
		t.Errorf("without the intermediate's list: %v", err)
	}
	if err := p.root.CheckCert(p.leaf, CRL(interList)); !errors.Is(err, ErrRevoked) || !strings.Contains(err.Error(), `"leaf.test"`) {
		t.Errorf("with the intermediate's list: %v", err)
	}
	if err := p.root.CheckCert(p.other, CRL(interList)); err != nil {
		t.Errorf("another certificate, not revoked: %v", err)
	}
	if err := p.root.CheckCert(p.other, CRL(staleCRL(t, p.inter))); !errors.Is(err, ErrStaleCRL) {
		t.Errorf("a stale list: %v", err)
	}

	// The root revokes the intermediate: its own revocation, no list needed.
	_ = p.root.Revoke(p.inter.Cert.SerialNumber)
	if err := p.root.CheckCert(p.other); !errors.Is(err, ErrRevoked) || !strings.Contains(err.Error(), `"inter"`) {
		t.Errorf("under a revoked intermediate: %v", err)
	}

	if err := p.root.CheckCert(nil); err == nil {
		t.Error("nil Cert")
	}
	if err := p.root.CheckCert(&Cert{}); err == nil {
		t.Error("Cert with no Leaf")
	}
}

func TestIncompleteChain(t *testing.T) {
	p := newPKI3(t)
	bare := &Cert{Leaf: p.leaf.Leaf} // a .crt that holds the leaf alone

	for name, err := range map[string]error{
		"Authority.CheckCert": p.root.CheckCert(bare),
		"Authority.Check":     p.root.Check(p.leaf.Leaf),
		"CheckCert":           CheckCert(p.leaf.Leaf, p.root.Pool()),
	} {
		if !errors.Is(err, ErrIncompleteChain) || !strings.Contains(err.Error(), `"leaf.test" was issued by "inter"`) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := p.root.CheckCert(bare, Intermediates(p.inter.Cert)); err != nil {
		t.Errorf("chain given with Intermediates: %v", err)
	}

	// Two levels: the chain given stops at the middle CA.
	root := must(NewRoot("root", MaxPathLen(2)))
	upper := must(root.NewIntermediate("upper", MaxPathLen(1)))
	lower := must(upper.NewIntermediate("lower"))
	c := must(lower.Issue("deep.test"))
	err := root.Check(c.Leaf, lower.Cert)
	if !errors.Is(err, ErrIncompleteChain) || !strings.Contains(err.Error(), `"lower" was issued by "upper"`) {
		t.Errorf("chain stops short: %v", err)
	}
	if err := root.CheckCert(c); err != nil {
		t.Errorf("the whole Cert: %v", err)
	}

	// Another root's certificate, with its whole chain: Go's error, not
	// ErrIncompleteChain.
	q := newPKI3(t)
	err = p.root.CheckCert(q.leaf)
	var unknown x509.UnknownAuthorityError
	if errors.Is(err, ErrIncompleteChain) || !errors.As(err, &unknown) {
		t.Errorf("another root: %v", err)
	}
}

func TestExpiredInChain(t *testing.T) {
	root := must(NewRoot("root"))
	old, under := expiredCA(t, root)
	c := &Cert{Leaf: under, Chain: []*x509.Certificate{old.Cert, root.Cert}}

	for name, err := range map[string]error{
		"Authority.CheckCert": root.CheckCert(c),
		"Authority.Check":     root.Check(under, old.Cert),
		"CheckCert":           CheckCert(under, root.Pool(), Intermediates(old.Cert)),
	} {
		if !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), `"old issuing CA"`) {
			t.Errorf("valid certificate under an expired intermediate, %s: %v", name, err)
		}
	}
	// Expired and revoked: expiry is reported - it is checked first.
	_ = root.Revoke(old.Cert.SerialNumber)
	if err := root.CheckCert(c); !errors.Is(err, ErrExpired) {
		t.Errorf("expired and revoked: %v", err)
	}

	// An expired leaf under a valid intermediate.
	p := newPKI3(t)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "ended.test"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
	}, p.inter.Cert, must(NewKey()).Public(), p.inter.Key)
	if err != nil {
		t.Fatal(err)
	}
	ended := &Cert{Leaf: must(x509.ParseCertificate(der)), Chain: p.leaf.Chain}
	if err := p.root.CheckCert(ended); !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), `"ended.test"`) {
		t.Errorf("expired leaf: %v", err)
	}
	// Expired and without its chain: expiry is reported first too.
	if err := p.root.CheckCert(&Cert{Leaf: ended.Leaf}); !errors.Is(err, ErrExpired) {
		t.Errorf("expired leaf, no chain: %v", err)
	}
}

// both runs a check through Authority.CheckCert and the package CheckCert.
func both(root *Authority, c *Cert, opts ...CheckOption) map[string]error {
	return map[string]error{
		"Authority.CheckCert": root.CheckCert(c, opts...),
		"CheckCert":           CheckCert(c.Leaf, root.Pool(), append([]CheckOption{Intermediates(c.Chain...)}, opts...)...),
	}
}

func isUsage(err error) bool {
	var invalid x509.CertificateInvalidError
	return errors.As(err, &invalid) && invalid.Reason == x509.IncompatibleUsage
}

func TestUsage(t *testing.T) {
	p := newPKI3(t)
	server := must(p.inter.Issue("api.test", ServerOnly))
	client := must(p.inter.Issue("client-a", ClientOnly))
	dual := p.leaf // Issue's default: both

	cases := []struct {
		name string
		c    *Cert
		uses []x509.ExtKeyUsage
		ok   bool
	}{
		{"server as server", server, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true},
		{"server as client", server, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false},
		{"client as client", client, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, true},
		{"client as server", client, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
		{"both as server and client", dual, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, true},
		{"server as server and client", server, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, false},
		{"both for code signing", dual, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, false},
		{"no Usage: anything", client, nil, true},
	}
	for _, tc := range cases {
		for fn, err := range both(p.root, tc.c, Usage(tc.uses...)) {
			if tc.ok && err != nil {
				t.Errorf("%s, %s: %v", tc.name, fn, err)
			}
			if !tc.ok && (!isUsage(err) || !strings.Contains(err.Error(), " is not for ")) {
				t.Errorf("%s, %s: %v, want an incompatible-usage error", tc.name, fn, err)
			}
		}
	}
	// Uses add up across options.
	if err := p.root.CheckCert(server, Usage(x509.ExtKeyUsageServerAuth), Usage(x509.ExtKeyUsageClientAuth)); !isUsage(err) {
		t.Errorf("uses in two options: %v", err)
	}

	// A certificate that lists no use may be used for anything.
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(5150), Subject: pkix.Name{CommonName: "no-uses.test"}, DNSNames: []string{"no-uses.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, p.inter.Cert, must(NewKey()).Public(), p.inter.Key)
	if err != nil {
		t.Fatal(err)
	}
	none := &Cert{Leaf: must(x509.ParseCertificate(der)), Chain: p.leaf.Chain}
	for fn, err := range both(p.root, none, Usage(x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning)) {
		if err != nil {
			t.Errorf("no uses listed, %s: %v", fn, err)
		}
	}

	// A CA that lists uses limits what is under it, as in Go's TLS.
	key := must(NewKey())
	der, err = x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(5151), Subject: pkix.Name{CommonName: "clients-only CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, p.root.Cert, key.Public(), p.root.Key)
	if err != nil {
		t.Fatal(err)
	}
	limited := &Authority{Cert: must(x509.ParseCertificate(der)), Key: key, Chain: []*x509.Certificate{p.root.Cert}}
	under := must(limited.Issue("srv.test")) // lists both uses itself
	for fn, err := range both(p.root, under, Usage(x509.ExtKeyUsageServerAuth)) {
		if !isUsage(err) {
			t.Errorf("server use under a clients-only CA, %s: %v", fn, err)
		}
	}
	for fn, err := range both(p.root, under, Usage(x509.ExtKeyUsageClientAuth)) {
		if err != nil {
			t.Errorf("client use under a clients-only CA, %s: %v", fn, err)
		}
	}

	// The first problem wins: revocation before use.
	_ = p.root.Revoke(p.inter.Cert.SerialNumber)
	if err := p.root.CheckCert(server, Usage(x509.ExtKeyUsageClientAuth)); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked and the wrong use: %v", err)
	}
}

func TestHost(t *testing.T) {
	p := newPKI3(t)
	c := must(p.inter.Issue("api.dmarts.app", Also("www.dmarts.app", "127.0.0.1", "::1"), Subject(pkix.Name{CommonName: "farhan"})))
	wild := must(p.inter.Issue("*.dmarts.app"))

	isHost := func(err error) bool {
		var h x509.HostnameError
		return errors.As(err, &h)
	}
	for _, tc := range []struct {
		c     *Cert
		hosts []string
		ok    bool
	}{
		{c, []string{"api.dmarts.app"}, true},
		{c, []string{"API.dmarts.app."}, true}, // case and a trailing dot, as Go's TLS
		{c, []string{"www.dmarts.app", "127.0.0.1", "::1"}, true},
		{c, []string{"api.dmarts.app", "other.dmarts.app"}, false}, // every host must match
		{c, []string{"10.0.0.1"}, false},
		{c, []string{"farhan"}, false}, // the common name is not a host
		{wild, []string{"api.dmarts.app"}, true},
		{wild, []string{"dmarts.app"}, false},
		{wild, []string{"a.b.dmarts.app"}, false}, // a wildcard is one label
	} {
		opts := []CheckOption{}
		for _, h := range tc.hosts {
			opts = append(opts, Host(h))
		}
		for fn, err := range both(p.root, tc.c, opts...) {
			if tc.ok && err != nil {
				t.Errorf("%s for %v, %s: %v", tc.c.Leaf.Subject.CommonName, tc.hosts, fn, err)
			}
			if !tc.ok && (!isHost(err) || !strings.Contains(err.Error(), "is not for host")) {
				t.Errorf("%s for %v, %s: %v, want a host error", tc.c.Leaf.Subject.CommonName, tc.hosts, fn, err)
			}
		}
	}
	if err := p.root.CheckCert(c, Host("")); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("empty host: %v", err)
	}
	// Use before host.
	server := must(p.inter.Issue("api.dmarts.app", ServerOnly))
	if err := p.root.CheckCert(server, Usage(x509.ExtKeyUsageClientAuth), Host("elsewhere.test")); !isUsage(err) {
		t.Errorf("wrong use and wrong host: %v", err)
	}
}
