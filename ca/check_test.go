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
