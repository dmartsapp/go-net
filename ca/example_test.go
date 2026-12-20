package ca_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	"github.com/dmartsapp/go-net/ca"
)

// A root, an intermediate under it, a server certificate from the
// intermediate - and a TLS connection that trusts only the root.
func Example() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	issuing, err := root.NewIntermediate("example issuing CA", ca.Permit("example.test", "127.0.0.0/8"))
	if err != nil {
		log.Fatal(err)
	}
	server, err := issuing.Issue("api.example.test", ca.Also("127.0.0.1"))
	if err != nil {
		log.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "hello over TLS")
	}))
	srv.TLS = server.ServerTLS()
	srv.StartTLS()
	defer srv.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: root.Pool()}}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
	// Output: hello over TLS
}

func ExampleNewRoot() {
	root, err := ca.NewRoot("dmarts root CA")
	if err != nil {
		log.Fatal(err)
	}
	alg, _ := ca.AlgorithmOf(root.Cert.PublicKey)
	fmt.Println(root.Cert.Subject.CommonName, root.Cert.IsCA, alg, root.Cert.MaxPathLen)
	// Output: dmarts root CA true ECDSA P-384 1
}

func ExampleAuthority() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	issuing, err := root.NewIntermediate("example issuing CA")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(issuing.Cert.Subject.CommonName, "issued by", issuing.Cert.Issuer.CommonName)
	fmt.Println(len(issuing.Chain), issuing.Root().Subject.CommonName)
	// Output:
	// example issuing CA issued by example root CA
	// 1 example root CA
}

func ExampleAuthority_NewIntermediate() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	// Only for names under example.test, ML-DSA-65 (post-quantum), two years.
	issuing, err := root.NewIntermediate("example issuing CA",
		ca.Permit("example.test"), ca.Key(ca.MLDSA65), ca.Valid(2*365*24*time.Hour))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(issuing.Cert.PermittedDNSDomains, issuing.Cert.MaxPathLen)
	// Output: [example.test] 0
}

func ExampleAuthority_Issue() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	c, err := root.Issue("db.example.test", ca.Also("10.0.0.5", "db"), ca.ServerOnly)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.Leaf.Subject.CommonName, c.Leaf.DNSNames, c.Leaf.IPAddresses)
	fmt.Println(c.Leaf.ExtKeyUsage[0] == x509.ExtKeyUsageServerAuth, len(c.Leaf.ExtKeyUsage))
	// Output:
	// db.example.test [db.example.test db] [10.0.0.5]
	// true 1
}

// A WireGuard peer's public key, certified: the peer made its key and sends
// only the public half. wg.Key's ECDH method gives the *ecdh.PublicKey; here
// crypto/ecdh makes one. A peer that checks the certificate with wg.CheckCert
// takes the key and the tunnel address from it.
func ExampleAuthority_IssueFor() {
	root, err := ca.NewRoot("wg root", ca.Permit("10.9.0.0/16"))
	if err != nil {
		log.Fatal(err)
	}
	peerKey, err := ecdh.X25519().GenerateKey(rand.Reader) // on the peer: wg.NewKey
	if err != nil {
		log.Fatal(err)
	}
	cert, err := root.IssueFor("peer-a", peerKey.PublicKey(), ca.Also("10.9.0.2"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(cert.Leaf.Subject.CommonName, cert.Leaf.IPAddresses)
	fmt.Println("key agreement only:", cert.Leaf.KeyUsage == x509.KeyUsageKeyAgreement)
	fmt.Println("private key here:", cert.Key != nil)
	fmt.Println("checks:", root.Check(cert.Leaf) == nil)
	// Output:
	// peer-a [10.9.0.2]
	// key agreement only: true
	// private key here: false
	// checks: true
}

func ExampleAuthority_Sign() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	// On the machine the certificate is for: a key that never leaves it, and a request.
	key, err := ca.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	csr, err := ca.NewRequest(key, "web.example.test")
	if err != nil {
		log.Fatal(err)
	}
	// At the CA: checked, then signed. The CA decides validity and usage.
	c, err := root.Sign(csr, ca.Valid(30*24*time.Hour))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.Leaf.Subject.CommonName, c.Key == nil)
	// Output: web.example.test true
}

func ExampleAuthority_Check() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	issuing, err := root.NewIntermediate("example issuing CA")
	if err != nil {
		log.Fatal(err)
	}
	c, err := issuing.Issue("api.example.test")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(root.Check(c.Leaf, issuing.Cert)) // the intermediate in between
	if err := issuing.Revoke(c.Leaf.SerialNumber); err != nil {
		log.Fatal(err)
	}
	fmt.Println(errors.Is(issuing.Check(c.Leaf), ca.ErrRevoked))
	// Output:
	// <nil>
	// true
}

func ExampleAuthority_Revoke() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	c, err := root.Issue("laptop-17.example.test", ca.ClientOnly)
	if err != nil {
		log.Fatal(err)
	}
	// The laptop was lost: revoked from now; the next CRL lists it.
	if err := root.Revoke(c.Leaf.SerialNumber); err != nil {
		log.Fatal(err)
	}
	fmt.Println(root.IsRevoked(c.Leaf.SerialNumber))
	// Output: true
}

func ExampleAuthority_IsRevoked() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	a, _ := root.Issue("a.example.test")
	b, _ := root.Issue("b.example.test")
	_ = root.Revoke(a.Leaf.SerialNumber)
	fmt.Println(root.IsRevoked(a.Leaf.SerialNumber), root.IsRevoked(b.Leaf.SerialNumber))
	// Output: true false
}

func ExampleAuthority_CRL() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	c, _ := root.Issue("old.example.test")
	_ = root.Revoke(c.Leaf.SerialNumber)
	pemCRL, err := root.CRL(ca.Valid(24 * time.Hour)) // publish it; make the next one before a day passes
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(pemCRL)
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(crl.RevokedCertificateEntries), crl.CheckSignatureFrom(root.Cert))
	// Output: 1 <nil>
}

func ExampleAuthority_PEM() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	issuing, _ := root.NewIntermediate("example issuing CA")
	cert, key, err := issuing.PEM()
	if err != nil {
		log.Fatal(err)
	}
	certs, _ := ca.ParseCerts(cert) // the intermediate, then the root
	_, err = ca.ParseKey(key)
	fmt.Println(len(certs), err)
	// Output: 2 <nil>
}

func ExampleAuthority_Pool() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	c, _ := root.Issue("api.example.test")
	_, err = c.Leaf.Verify(x509.VerifyOptions{Roots: root.Pool(), DNSName: "api.example.test"})
	fmt.Println(err)
	// Output: <nil>
}

func ExampleAuthority_Root() {
	// Two levels of intermediates: the root must allow them.
	root, err := ca.NewRoot("example root CA", ca.MaxPathLen(2))
	if err != nil {
		log.Fatal(err)
	}
	mid, err := root.NewIntermediate("example issuing CA", ca.MaxPathLen(1))
	if err != nil {
		log.Fatal(err)
	}
	low, err := mid.NewIntermediate("example team CA")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(low.Root().Subject.CommonName, root.Root() == root.Cert)
	// Output: example root CA true
}

func ExampleAuthority_Save() {
	root, err := ca.NewRoot("example root CA")
	if err != nil {
		log.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "pki")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := root.Save(dir); err != nil { // ca.crt, ca.key (0600)
		log.Fatal(err)
	}
	again, err := ca.Load(dir)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(again.Cert.Equal(root.Cert))
	// Output: true
}

func ExampleLoad() {
	// A CA kept on disk - by Save, or openssl's: ca.crt and ca.key.
	issuing, err := ca.Load("/etc/pki/issuing")
	if err != nil {
		log.Fatal(err)
	}
	c, err := issuing.Issue("api.example.test")
	if err != nil {
		log.Fatal(err)
	}
	if err := c.Save("/etc/pki/certs", ca.Names("api.crt", "api.key")); err != nil {
		log.Fatal(err)
	}
}

func ExampleLoad_otherTools() {
	// mkcert's root CA
	mk, err := ca.Load("/home/me/.local/share/mkcert", ca.Names("rootCA.pem", "rootCA-key.pem"))
	if err != nil {
		log.Fatal(err)
	}
	// openssl's demoCA, its revocations included
	demo, err := ca.Load("demoCA", ca.Names("cacert.pem", "private/cakey.pem"), ca.CRLFile("crl.pem"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(mk.Cert.Subject.CommonName, demo.Cert.Subject.CommonName)
}

func ExampleCert() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, err := issuing.Issue("api.example.test")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.Leaf.Subject.CommonName, len(c.Chain), c.Key != nil)
	// Output: api.example.test 2 true
}

func ExampleCert_ServerTLS() {
	root, _ := ca.NewRoot("example root CA")
	c, err := root.Issue("api.example.test", ca.ServerOnly)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: ":8443", TLSConfig: c.ServerTLS(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServeTLS("", "")) // the certificate comes from TLSConfig
}

func ExampleCert_ClientTLS() {
	root, _ := ca.NewRoot("example root CA")
	c, err := root.Issue("backup-job", ca.ClientOnly)
	if err != nil {
		log.Fatal(err)
	}
	// Trusts servers from root; shows c when a server asks.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: c.ClientTLS()}}
	resp, err := client.Get("https://api.example.test:8443/")
	if err != nil {
		log.Fatal(err)
	}
	_ = resp.Body.Close()
}

func ExampleCert_MutualTLS() {
	root, _ := ca.NewRoot("cluster root CA")
	a, _ := root.Issue("node-a")
	b, _ := root.Issue("node-b")

	ln, err := tls.Listen("tcp", "127.0.0.1:0", a.MutualTLS())
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.(*tls.Conn).Handshake()
		_, _ = fmt.Fprintln(conn, "hello, "+conn.(*tls.Conn).ConnectionState().PeerCertificates[0].Subject.CommonName)
	}()

	cfg := b.MutualTLS()
	cfg.ServerName = "node-a"
	conn, err := tls.Dial("tcp", ln.Addr().String(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	line, _ := io.ReadAll(conn)
	fmt.Print(string(line))
	// Output: hello, node-b
}

func ExampleCert_TLS() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("api.example.test")
	pair, err := c.TLS() // for a tls.Config of your own
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	fmt.Println(len(cfg.Certificates[0].Certificate)) // the leaf; the root is left out
	// Output: 1
}

func ExampleCert_PEM() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("api.example.test")
	cert, key, err := c.PEM() // as nginx, haproxy or openssl take them
	if err != nil {
		log.Fatal(err)
	}
	certs, _ := ca.ParseCerts(cert)
	fmt.Println(len(certs), len(key) > 0)
	// Output: 2 true
}

func ExampleCert_Root() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, _ := issuing.Issue("api.example.test")
	fmt.Println(c.Root().Subject.CommonName)
	// Output: example root CA
}

func ExampleCert_Save() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("api.example.test")
	dir, _ := os.MkdirTemp("", "certs")
	defer func() { _ = os.RemoveAll(dir) }()
	if err := c.Save(dir); err != nil { // cert.crt, cert.key (0600)
		log.Fatal(err)
	}
	again, err := ca.LoadCert(dir)
	fmt.Println(again.Leaf.Equal(c.Leaf), err)

	// A second certificate in the same directory needs its own names:
	// Save does not replace another certificate's files.
	web, _ := root.Issue("web.example.test")
	fmt.Println(web.Save(dir) != nil, web.Save(dir, ca.Names("web.crt", "web.key")))
	// Output:
	// true <nil>
	// true <nil>
}

func ExampleLoadCert() {
	// cfssl's names: web.pem and web-key.pem
	c, err := ca.LoadCert("/etc/pki/certs", ca.Names("web.pem", "web-key.pem"))
	if err != nil {
		log.Fatal(err)
	}
	if time.Until(c.Leaf.NotAfter) < 14*24*time.Hour {
		fmt.Println("renew it")
	}
}

func ExampleNames() {
	dir, _ := os.MkdirTemp("", "pki")
	defer func() { _ = os.RemoveAll(dir) }()

	root, _ := ca.NewRoot("example root CA")
	if err := root.Save(dir, ca.Names("rootCA.crt", "rootCA.key")); err != nil {
		log.Fatal(err)
	}
	again, err := ca.Load(dir, ca.Names("rootCA.crt", "rootCA.key"))
	fmt.Println(again.Cert.Equal(root.Cert), err)

	// A certificate in one tree and its key in another: absolute names
	// leave the directory out.
	c, _ := root.Issue("api.example.test")
	certs, keys := filepath.Join(dir, "certs"), filepath.Join(dir, "private")
	if err := c.Save("", ca.Names(filepath.Join(certs, "api.pem"), filepath.Join(keys, "api.key"))); err != nil {
		log.Fatal(err)
	}
	// Only the certificate: a client checking it needs no key.
	only, err := ca.LoadCert(certs, ca.Names("api.pem", ""))
	fmt.Println(only.Key == nil, err)
	// Output:
	// true <nil>
	// true <nil>
}

func ExampleCRLFile() {
	dir, _ := os.MkdirTemp("", "pki")
	defer func() { _ = os.RemoveAll(dir) }()

	// Two CAs in one directory: each has its own names and its own CRL.
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, _ := issuing.Issue("old.example.test")
	_ = issuing.Revoke(c.Leaf.SerialNumber)
	r, _ := root.Issue("retired.example.test")
	_ = root.Revoke(r.Leaf.SerialNumber)
	if err := root.Save(dir, ca.Names("root.crt", "root.key")); err != nil { // and crl.pem
		log.Fatal(err)
	}
	// crl.pem is the root's: without CRLFile, Save refuses.
	fmt.Println(issuing.Save(dir, ca.Names("issuing.crt", "issuing.key")) != nil)
	if err := issuing.Save(dir, ca.Names("issuing.crt", "issuing.key"), ca.CRLFile("issuing.crl")); err != nil {
		log.Fatal(err)
	}
	again, err := ca.Load(dir, ca.Names("issuing.crt", "issuing.key"), ca.CRLFile("issuing.crl"))
	fmt.Println(again.IsRevoked(c.Leaf.SerialNumber), err)
	// Output:
	// true
	// true <nil>
}

func ExampleFileOption() {
	// FileOptions say which files Load, LoadCert and Save use; without
	// them, a CA is ca.crt, ca.key and crl.pem, a certificate cert.crt and
	// cert.key.
	opts := []ca.FileOption{ca.Names("issuing.pem", "issuing-key.pem"), ca.CRLFile("issuing.crl")}
	issuing, err := ca.Load("/etc/pki", opts...)
	if err != nil {
		log.Fatal(err)
	}
	if err := issuing.Save("/etc/pki", opts...); err != nil {
		log.Fatal(err)
	}
}

func ExampleNewKey() {
	key, err := ca.NewKey(ca.Key(ca.Ed25519))
	if err != nil {
		log.Fatal(err)
	}
	alg, _ := ca.AlgorithmOf(key.Public())
	fmt.Println(alg)
	// Output: Ed25519
}

func ExampleNewRequest() {
	key, _ := ca.NewKey()
	csr, err := ca.NewRequest(key, "web.example.test", ca.Also("www.example.test"),
		ca.Subject(pkix.Name{Organization: []string{"Example Ltd"}}))
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(csr)
	req, _ := x509.ParseCertificateRequest(block.Bytes)
	fmt.Println(req.Subject.CommonName, req.DNSNames, req.Subject.Organization)
	// Output: web.example.test [web.example.test www.example.test] [Example Ltd]
}

func ExampleKeyPEM() {
	key, _ := ca.NewKey()
	b, err := ca.KeyPEM(key) // PKCS#8, as openssl pkey reads it
	if err != nil {
		log.Fatal(err)
	}
	again, err := ca.ParseKey(b)
	fmt.Println(string(b[:27]), again != nil, err)
	// Output: -----BEGIN PRIVATE KEY----- true <nil>
}

func ExampleParseKey() {
	b, err := os.ReadFile(filepath.Join("/etc/pki/certs", "api.key"))
	if err != nil {
		log.Fatal(err)
	}
	key, err := ca.ParseKey(b) // PKCS#8, or openssl's older EC and RSA forms
	if err != nil {
		log.Fatal(err)
	}
	alg, err := ca.AlgorithmOf(key.Public())
	fmt.Println(alg, err)
}

func ExampleCertPEM() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("api.example.test")
	bundle := ca.CertPEM(c.Leaf, root.Cert)
	certs, _ := ca.ParseCerts(bundle)
	fmt.Println(len(certs))
	// Output: 2
}

func ExampleParseCerts() {
	b, err := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	if err != nil {
		log.Fatal(err)
	}
	certs, err := ca.ParseCerts(b)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(certs), "certificates")
}

func ExampleAlgorithm() {
	for _, a := range []ca.Algorithm{ca.P256, ca.P384, ca.P521, ca.Ed25519, ca.MLDSA65, ca.MLDSA87, ca.RSA4096} {
		fmt.Println(a)
	}
	// Output:
	// ECDSA P-256
	// ECDSA P-384
	// ECDSA P-521
	// Ed25519
	// ML-DSA-65
	// ML-DSA-87
	// RSA-4096
}

func ExampleAlgorithm_String() {
	fmt.Printf("keys: %s\n", ca.MLDSA87)
	// Output: keys: ML-DSA-87
}

func ExampleAlgorithmOf() {
	key, _ := ca.NewKey(ca.Key(ca.P521))
	a, err := ca.AlgorithmOf(key.Public())
	fmt.Println(a, err)
	// Output: ECDSA P-521 <nil>
}

func ExampleParseAlgorithm() {
	for _, name := range []string{"p-256", "ECDSA P-384", "ml-dsa-65", "RSA4096"} {
		a, err := ca.ParseAlgorithm(name)
		fmt.Println(a, err)
	}
	_, err := ca.ParseAlgorithm("RSA2048")
	fmt.Println(err != nil)
	// Output:
	// ECDSA P-256 <nil>
	// ECDSA P-384 <nil>
	// ML-DSA-65 <nil>
	// RSA-4096 <nil>
	// true
}

func ExampleOption() {
	root, _ := ca.NewRoot("example root CA")
	opts := []ca.Option{ca.Valid(7 * 24 * time.Hour)}
	if internalOnly := true; internalOnly {
		opts = append(opts, ca.Key(ca.Ed25519))
	}
	c, err := root.Issue("svc.example.test", opts...)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.Leaf.PublicKeyAlgorithm)
	// Output: Ed25519
}

func ExampleAlso() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("api.example.test", ca.Also("api", "10.0.0.5", "::1", "ops@example.test", "spiffe://example.test/api"))
	fmt.Println(c.Leaf.DNSNames, c.Leaf.IPAddresses, c.Leaf.EmailAddresses, c.Leaf.URIs[0])
	// Output: [api.example.test api] [10.0.0.5 ::1] [ops@example.test] spiffe://example.test/api
}

func ExampleKey() {
	root, _ := ca.NewRoot("example root CA", ca.Key(ca.MLDSA87))
	c, _ := root.Issue("api.example.test", ca.Key(ca.MLDSA65))
	ra, _ := ca.AlgorithmOf(root.Cert.PublicKey)
	ca2, _ := ca.AlgorithmOf(c.Leaf.PublicKey)
	fmt.Println(ra, ca2)
	// Output: ML-DSA-87 ML-DSA-65
}

func ExampleMaxPathLen() {
	// A root that allows two levels of intermediates below it.
	root, _ := ca.NewRoot("example root CA", ca.MaxPathLen(2))
	fmt.Println(root.Cert.MaxPathLen)
	// Output: 2
}

func ExamplePermit() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA", ca.Permit("example.test", "10.0.0.0/8"))
	_, err := issuing.Issue("api.example.test", ca.Also("10.1.2.3"))
	fmt.Println(err)
	_, err = issuing.Issue("evil.example.com")
	fmt.Println(err != nil)
	// Output:
	// <nil>
	// true
}

func ExampleSubject() {
	root, err := ca.NewRoot("example root CA", ca.Subject(pkix.Name{Organization: []string{"Example Ltd"}, Country: []string{"BD"}}))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(root.Cert.Subject) // the common name is the first name

	// A common name in Subject is the certificate's; the names are still names.
	cert, err := root.Issue("shint.dmarts.app", ca.Also("192.168.1.110"),
		ca.Subject(pkix.Name{CommonName: "farhan", Organization: []string{"devs"}}))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(cert.Leaf.Subject, cert.Leaf.DNSNames, cert.Leaf.IPAddresses)
	// Output:
	// CN=example root CA,O=Example Ltd,C=BD
	// CN=farhan,O=devs [shint.dmarts.app] [192.168.1.110]
}

// Kubernetes users' client certificates: Kubernetes reads the user from the
// common name and the groups from the organisations. In a certificate for
// clients only, a user that is not a host name ("system:node:worker1") is the
// common name only; one that could be ("farhan") is a DNS name too, which
// Kubernetes ignores.
func ExampleAuthority_Issue_kubernetes() {
	root, err := ca.NewRoot("cluster root CA")
	if err != nil {
		log.Fatal(err)
	}
	admin, err := root.Issue("farhan", ca.ClientOnly, ca.Subject(pkix.Name{Organization: []string{"system:masters"}}))
	if err != nil {
		log.Fatal(err)
	}
	node, err := root.Issue("system:node:worker1", ca.ClientOnly, ca.Subject(pkix.Name{Organization: []string{"system:nodes"}}))
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range []*ca.Cert{admin, node} {
		fmt.Println(c.Leaf.Subject, c.Leaf.DNSNames)
	}
	// kubectl's credentials: the certificate, the key, and the cluster's CA.
	certPEM, keyPEM, err := admin.PEM()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(certPEM) > 0, len(keyPEM) > 0)
	// Output:
	// CN=farhan,O=system:masters [farhan]
	// CN=system:node:worker1,O=system:nodes []
	// true true
}

func ExampleValid() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("api.example.test", ca.Valid(48*time.Hour))
	fmt.Println(c.Leaf.NotAfter.Sub(c.Leaf.NotBefore).Round(time.Hour) <= 49*time.Hour)
	// Output: true
}

// Revoking an intermediate refuses every certificate under it.
func ExampleAuthority_Check_revokedIntermediate() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, _ := issuing.Issue("api.example.test")

	// The issuing CA's key was stolen.
	_ = root.Revoke(issuing.Cert.SerialNumber)
	fmt.Println(errors.Is(root.Check(c.Leaf, issuing.Cert), ca.ErrRevoked))
	// Output: true
}

// A receiver has the root and the CRLs the CAs publish - not the CAs.
func ExampleCheckCert() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, _ := issuing.Issue("api.example.test")
	_ = root.Revoke(issuing.Cert.SerialNumber)

	// What the receiver fetched from where the CAs publish.
	rootCRL, _ := root.CRL()
	issuingCRL, _ := issuing.CRL()
	l1, err := ca.ParseCRL(rootCRL)
	if err != nil {
		log.Fatal(err)
	}
	l2, err := ca.ParseCRL(issuingCRL)
	if err != nil {
		log.Fatal(err)
	}

	err = ca.CheckCert(c.Leaf, root.Pool(), ca.Intermediates(c.Chain...), ca.CRL(l1, l2))
	fmt.Println(errors.Is(err, ca.ErrRevoked))
	// Output: true
}

func ExampleCheckOption() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, _ := issuing.Issue("api.example.test")

	opts := []ca.CheckOption{ca.Intermediates(issuing.Cert)}
	if pemCRL, err := issuing.CRL(); err == nil {
		if l, err := ca.ParseCRL(pemCRL); err == nil {
			opts = append(opts, ca.CRL(l))
		}
	}
	fmt.Println(ca.CheckCert(c.Leaf, root.Pool(), opts...))
	// Output: <nil>
}

func ExampleIntermediates() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, _ := issuing.Issue("api.example.test")

	fmt.Println(ca.CheckCert(c.Leaf, root.Pool()) == nil)                                 // no way to the root
	fmt.Println(ca.CheckCert(c.Leaf, root.Pool(), ca.Intermediates(issuing.Cert)) == nil) // through the intermediate
	// Output:
	// false
	// true
}

func ExampleCRL() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("laptop-17.example.test", ca.ClientOnly)
	_ = root.Revoke(c.Leaf.SerialNumber)
	pemCRL, _ := root.CRL()
	l, _ := ca.ParseCRL(pemCRL)

	fmt.Println(ca.CheckCert(c.Leaf, root.Pool()) == nil) // no CRL: revocation not checked
	fmt.Println(errors.Is(ca.CheckCert(c.Leaf, root.Pool(), ca.CRL(l)), ca.ErrRevoked))
	// Output:
	// true
	// true
}

func ExampleParseCRL() {
	dir, err := os.MkdirTemp("", "ca-example")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("old.example.test")
	_ = root.Revoke(c.Leaf.SerialNumber)
	if err := root.Save(dir); err != nil { // writes crl.pem
		log.Fatal(err)
	}

	b, err := os.ReadFile(filepath.Join(dir, "crl.pem")) //nolint:gosec // G304: the example's own file
	if err != nil {
		log.Fatal(err)
	}
	l, err := ca.ParseCRL(b)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(l.RevokedCertificateEntries), l.NextUpdate.After(time.Now()))
	// Output: 1 true
}

// A mutual TLS server that refuses clients under a revoked CA.
func ExampleRevocations() {
	root, _ := ca.NewRoot("cluster root CA")
	issuing, _ := root.NewIntermediate("cluster issuing CA")
	server, _ := issuing.Issue("127.0.0.1")
	client, _ := issuing.Issue("node-b", ca.ClientOnly)

	var revs ca.Revocations
	cfg := server.MutualTLS()
	cfg.VerifyConnection = revs.VerifyConnection

	// The issuing CA is compromised: the root revokes it and publishes a CRL,
	// and the server sets it.
	_ = root.Revoke(issuing.Cert.SerialNumber)
	pemCRL, _ := root.CRL()
	l, _ := ca.ParseCRL(pemCRL)
	revs.Set(l)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		done <- conn.(*tls.Conn).Handshake()
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), client.MutualTLS())
	if err == nil {
		_, _ = conn.Read(make([]byte, 1)) // TLS 1.3: the server's refusal arrives here
		_ = conn.Close()
	}
	fmt.Println(errors.Is(<-done, ca.ErrRevoked))
	// Output: true
}

func ExampleRevocations_Set() {
	root, _ := ca.NewRoot("example root CA")
	var revs ca.Revocations

	// Fetch the issuers' lists and set them again before they end: a CRL is
	// current for CRLLife (7 days) unless made with Valid.
	refresh := func() {
		pemCRL, err := root.CRL() // in a real server: fetched from where the CA publishes it
		if err != nil {
			return // keep the lists there are until they go out of date
		}
		if l, err := ca.ParseCRL(pemCRL); err == nil {
			revs.Set(l)
		}
	}
	refresh() // at start, then from a time.Ticker - every hour, say
	fmt.Println("lists set")
	// Output: lists set
}

func ExampleRevocations_VerifyConnection() {
	root, _ := ca.NewRoot("example root CA")
	server, _ := root.Issue("api.example.test")

	var revs ca.Revocations
	// A client refuses a server whose certificate is revoked.
	client := server.ClientTLS()
	client.VerifyConnection = revs.VerifyConnection
	// A server refuses such a client: it must verify client certificates.
	srv := server.MutualTLS()
	srv.VerifyConnection = revs.VerifyConnection
	fmt.Println(srv.ClientAuth == tls.RequireAndVerifyClientCert)
	// Output: true
}

// The CA checks a whole Cert: the chain comes with it.
func ExampleAuthority_CheckCert() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, _ := issuing.Issue("api.example.test")
	fmt.Println(root.CheckCert(c))

	// The issuing CA revoked the certificate: the root learns it from the
	// issuing CA's list.
	_ = issuing.Revoke(c.Leaf.SerialNumber)
	pemCRL, _ := issuing.CRL()
	l, _ := ca.ParseCRL(pemCRL)
	fmt.Println(errors.Is(root.CheckCert(c, ca.CRL(l)), ca.ErrRevoked))
	// Output:
	// <nil>
	// true
}

// A certificate saved without its chain cannot be followed to the root.
func ExampleAuthority_CheckCert_incompleteChain() {
	root, _ := ca.NewRoot("example root CA")
	issuing, _ := root.NewIntermediate("example issuing CA")
	c, _ := issuing.Issue("api.example.test")

	bare := &ca.Cert{Leaf: c.Leaf} // a .crt holding the certificate alone
	err := root.CheckCert(bare)
	fmt.Println(errors.Is(err, ca.ErrIncompleteChain))
	fmt.Println(err)
	fmt.Println(root.CheckCert(bare, ca.Intermediates(issuing.Cert)))
	// Output:
	// true
	// ca: the chain to the root is incomplete: "api.example.test" was issued by "example issuing CA", whose certificate was not given - give the certificate's chain
	// <nil>
}

func ExampleUsage() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("laptop-17.example.test", ca.ClientOnly)

	fmt.Println(root.CheckCert(c, ca.Usage(x509.ExtKeyUsageClientAuth)))
	err := root.CheckCert(c, ca.Usage(x509.ExtKeyUsageServerAuth))
	var invalid x509.CertificateInvalidError
	fmt.Println(errors.As(err, &invalid) && invalid.Reason == x509.IncompatibleUsage)
	// Output:
	// <nil>
	// true
}

func ExampleHost() {
	root, _ := ca.NewRoot("example root CA")
	c, _ := root.Issue("api.example.test", ca.Also("127.0.0.1"))

	fmt.Println(root.CheckCert(c, ca.Host("api.example.test"), ca.Host("127.0.0.1")))
	err := root.CheckCert(c, ca.Host("www.example.test"))
	var wrong x509.HostnameError
	fmt.Println(errors.As(err, &wrong))
	// Output:
	// <nil>
	// true
}
