package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sync"
	"time"

	"github.com/dmartsapp/go-net/internal/pki"
)

// Authority is a CA - a root, or an intermediate - and its key: what signs
// certificates. Make one with NewRoot, NewIntermediate, Sign with AsCA (the
// key is then elsewhere: Load it where it is), or Load. Its zero value is not
// a CA.
//
// It keeps the serial numbers it revoked, in memory, for Check, IsRevoked
// and CRL; Save writes them (in crl.pem) and Load reads them back. It may be
// used by several goroutines at once.
type Authority struct {
	Cert  *x509.Certificate   // the CA's own certificate
	Key   crypto.Signer       // the CA's private key: whoever has it can sign as the CA
	Chain []*x509.Certificate // its issuers, nearest first, up to the root; empty for a root

	mu        sync.Mutex
	revoked   []x509.RevocationListEntry
	crlNumber int64
}

// NewRoot makes a root CA: a self-signed certificate called name - its common
// name, such as "dmarts root CA", which need not be a host name - with a new
// key: ECDSA P-384, valid RootLife (10 years), allowing one intermediate
// below it, signing for any name. Key, Valid, MaxPathLen, Permit and Subject
// change that; other options are ignored.
//
// The certificate may sign certificates and CRLs (key usages certSign,
// cRLSign and digitalSignature), and has a random 127-bit serial number. An
// empty name, a malformed Permit entry or an algorithm it does not make is
// an error.
//
// Keep a root's key offline: Save it, take it out only to make or renew an
// intermediate, and let the intermediates sign everything else.
func NewRoot(name string, opts ...Option) (*Authority, error) {
	s := options(opts)
	key, err := newKey(s.alg, P384)
	if err != nil {
		return nil, err
	}
	if !s.hasMaxPath {
		s.maxPath = 1
	}
	tmpl, err := caTemplate(name, s, key.Public(), RootLife)
	if err != nil {
		return nil, err
	}
	tmpl.SignatureAlgorithm = signatureFor(key)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Authority{Cert: cert, Key: key}, nil
}

// NewIntermediate makes an intermediate CA under a, called name (its common
// name), with a new key: ECDSA P-384, valid IntermediateLife (5 years, and
// never beyond a's end), signing end certificates only (path length 0). Key,
// Valid, MaxPathLen, Permit and Subject change that; other options are
// ignored.
//
// It is an error when name is empty, when a is not a CA or has expired, or
// when a's path length allows no more CAs below it (an intermediate made
// with the defaults allows none).
func (a *Authority) NewIntermediate(name string, opts ...Option) (*Authority, error) {
	s := options(opts)
	key, err := newKey(s.alg, P384)
	if err != nil {
		return nil, err
	}
	tmpl, err := caTemplate(name, s, key.Public(), IntermediateLife)
	if err != nil {
		return nil, err
	}
	cert, err := a.sign(tmpl, key.Public())
	if err != nil {
		return nil, err
	}
	return &Authority{Cert: cert, Key: key, Chain: a.issuers()}, nil
}

// Issue makes an end certificate for name - and the names Also adds - with a
// new key: ECDSA P-256, valid CertLife (90 days, and never beyond a's end),
// for TLS servers and clients. Key, Valid, Also, ServerOnly or ClientOnly,
// and Subject change that; other options are ignored. The returned Cert
// holds the certificate, its chain up to the root, and the new key.
//
// name and the names Also adds go into the certificate as DNS names, IP
// addresses, email addresses and URIs, by their form (see the package's
// Names); name is also the subject's common name, unless Subject gives one.
// The certificate's key usage is digitalSignature (and keyEncipherment for
// RSA), its extended key usages serverAuth and clientAuth, or the one
// ServerOnly or ClientOnly leaves.
//
// A certificate for clients only (ClientOnly) may be for an identity that is
// not a host name, an address, an email address or a URI - a Kubernetes user
// such as "system:node:worker1": that name is then the common name only, and
// the certificate needs no other. Kubernetes reads the user from the common
// name and the groups from the organisations (Subject).
//
// It is an error when a name is malformed (for a server certificate, name
// too), when there is no name at all, when a name is outside a's Permit
// limits, and when a is not a CA or has expired.
func (a *Authority) Issue(name string, opts ...Option) (*Cert, error) {
	s := options(opts)
	all := append([]string{name}, s.also...)
	if !s.server {
		if _, err := sortNames([]string{name}); err != nil {
			all = s.also // an identity, not a name: the common name only
		}
	}
	key, err := newKey(s.alg, P256)
	if err != nil {
		return nil, err
	}
	tmpl, err := leafTemplate(name, all, s, key.Public())
	if err != nil {
		return nil, err
	}
	cert, err := a.sign(tmpl, key.Public())
	if err != nil {
		return nil, err
	}
	return &Cert{Leaf: cert, Chain: a.issuers(), Key: key}, nil
}

// IssueFor makes an end certificate for a public key made elsewhere that
// cannot sign a certificate request: an X25519 key, WireGuard's
// (*ecdh.PublicKey; wg's Key.ECDH gives one). It is for name - and the names
// Also adds, such as the peer's tunnel address - valid CertLife (90 days, and
// never beyond a's end); Valid, Also and Subject change that, other options
// are ignored. The certificate's only key usage is keyAgreement, with no
// extended key usage: it is not a TLS certificate. The returned Cert has no
// Key: the private key stays with whoever made it.
//
// name may be an identity rather than a host name ("peer-a", "office
// router"): it is then the common name only. With no proof of possession -
// an X25519 key cannot sign a request - IssueFor certifies the key it is
// handed: whoever hands it over has to be trusted, as with WireGuard's own
// peer setup.
//
// A key that can sign is refused: certify it with Sign, from a request that
// proves its holder has the key. A key this package does not accept is
// ErrWeakKey. It is an error, too, when a name is malformed, when a name is
// outside a's Permit limits, and when a is not a CA or has expired.
func (a *Authority) IssueFor(name string, pub crypto.PublicKey, opts ...Option) (*Cert, error) {
	alg, err := AlgorithmOf(pub)
	if err != nil {
		return nil, err
	}
	if alg != X25519 {
		return nil, fmt.Errorf("ca: a %s key can sign: certify it with Sign, from a request that proves its holder has the key", alg)
	}
	s := options(opts)
	s.server, s.client = false, false
	all := append([]string{name}, s.also...)
	if _, err := sortNames([]string{name}); err != nil {
		all = s.also // an identity, not a name: the common name only
	}
	tmpl, err := leafTemplate(name, all, s, pub)
	if err != nil {
		return nil, err
	}
	tmpl.KeyUsage = x509.KeyUsageKeyAgreement
	cert, err := a.sign(tmpl, pub)
	if err != nil {
		return nil, err
	}
	return &Cert{Leaf: cert, Chain: a.issuers()}, nil
}

// Sign signs a certificate request (PEM or DER, as NewRequest and openssl
// req make it), made elsewhere with a key that never leaves there - after
// checking it: its signature, that its key is one this package accepts
// (ErrWeakKey otherwise), that its names are well formed, and that this CA
// may sign for them. From the request it takes the subject, the names and the
// key, and nothing else - not the key usages, nor a request to be a CA, nor
// any other extension it asks for: the CA decides the rest.
//
// By default it makes an end certificate, as Issue does: valid CertLife,
// for servers and clients; Valid, ServerOnly or ClientOnly, Also (added to
// the request's names) and Subject (in place of the request's) apply. The
// request's common name is a name in the certificate too if it is one;
// otherwise ("Alice Smith", "system:node:worker1") it stays the common name
// only. A request with a common name and no names - as Kubernetes makes for
// its users and nodes - is signed with ClientOnly, and refused without it.
//
// With AsCA it makes an intermediate CA instead, as NewIntermediate does:
// valid IntermediateLife, path length 0, unless Valid, MaxPathLen, Permit or
// Subject say otherwise.
//
// The returned Cert has no Key: the key stayed with whoever made the request.
func (a *Authority) Sign(request []byte, opts ...Option) (*Cert, error) {
	csr, err := parseRequest(request)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("ca: the request's signature: %w", err)
	}
	if _, err := AlgorithmOf(csr.PublicKey); err != nil {
		return nil, err
	}
	s := options(opts)
	var tmpl *x509.Certificate
	if s.asCA {
		if s.subject == nil {
			s.subject = &csr.Subject
		}
		tmpl, err = caTemplate(csr.Subject.CommonName, s, csr.PublicKey, IntermediateLife)
	} else {
		// The common name is a name too, if it is one; otherwise ("Alice
		// Smith") only the subject's, with the names in the request.
		var all []string
		cnIsName := false
		if cn := csr.Subject.CommonName; cn != "" {
			if _, err := sortNames([]string{cn}); err == nil {
				all, cnIsName = append(all, cn), true
			}
		}
		all = append(all, csr.DNSNames...)
		for _, ip := range csr.IPAddresses {
			all = append(all, ip.String())
		}
		all = append(all, csr.EmailAddresses...)
		for _, u := range csr.URIs {
			all = append(all, u.String())
		}
		given := s.subject != nil && s.subject.CommonName != "" // Subject's common name wins
		if s.subject == nil {
			s.subject = &csr.Subject
		}
		all = append(all, s.also...)
		first := ""
		if len(all) > 0 {
			first = all[0]
		}
		tmpl, err = leafTemplate(first, all, s, csr.PublicKey)
		if err == nil && !cnIsName && !given && csr.Subject.CommonName != "" {
			tmpl.Subject.CommonName = csr.Subject.CommonName
		}
	}
	if err != nil {
		return nil, err
	}
	cert, err := a.sign(tmpl, csr.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Cert{Leaf: cert, Chain: a.issuers()}, nil
}

func parseRequest(b []byte) (*x509.CertificateRequest, error) {
	if block, _ := pem.Decode(b); block != nil {
		if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
			return nil, fmt.Errorf("ca: a %q, not a certificate request", block.Type)
		}
		b = block.Bytes
	}
	csr, err := x509.ParseCertificateRequest(b)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return csr, nil
}

// issuers is the chain a certificate a signs has above it: a, then a's own.
func (a *Authority) issuers() []*x509.Certificate {
	return append([]*x509.Certificate{a.Cert}, a.Chain...)
}

// Root is the root CA's certificate at the top of a's chain - a.Cert itself,
// for a root. It is what clients and servers that trust a's certificates must
// have (see Pool).
func (a *Authority) Root() *x509.Certificate {
	if len(a.Chain) == 0 {
		return a.Cert
	}
	return a.Chain[len(a.Chain)-1]
}

// Pool is a new pool holding the root only: tls.Config's RootCAs for a client
// that trusts this CA's certificates, or ClientCAs for a server that takes
// client certificates from it. Intermediates are not in it: a certificate's
// holder sends them (Cert.TLS does).
func (a *Authority) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.Root())
	return p
}

// serial is a random serial number of 127 bits, never zero.
func serial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

func caTemplate(name string, s settings, pub crypto.PublicKey, life time.Duration) (*x509.Certificate, error) {
	if name == "" {
		return nil, errors.New("ca: a CA needs a name")
	}
	if s.life > 0 {
		life = s.life
	}
	c, err := sortPermit(s.permit)
	if err != nil {
		return nil, err
	}
	tmpl, err := base(name, s, pub, life)
	if err != nil {
		return nil, err
	}
	tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	tmpl.BasicConstraintsValid = true
	tmpl.IsCA = true
	tmpl.MaxPathLen = s.maxPath
	tmpl.MaxPathLenZero = s.maxPath == 0
	if !c.empty() {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = c.dns
		tmpl.PermittedIPRanges = c.ips
		tmpl.PermittedEmailAddresses = c.emails
	}
	return tmpl, nil
}

// leafTemplate is an end certificate for the names in all, with cn as its
// common name unless Subject gives one. A certificate for clients only may
// have no names, as long as it has a common name: the client's identity.
func leafTemplate(cn string, all []string, s settings, pub crypto.PublicKey) (*x509.Certificate, error) {
	n, err := sortNames(all)
	if err != nil {
		return nil, err
	}
	if len(cn) > 64 { // the longest common name X.509 allows
		cn = ""
	}
	hasCN := cn != "" || (s.subject != nil && s.subject.CommonName != "")
	if n.empty() && (s.server || !hasCN) {
		return nil, errors.New("ca: a certificate needs a name")
	}
	life := CertLife
	if s.life > 0 {
		life = s.life
	}
	tmpl, err := base(cn, s, pub, life)
	if err != nil {
		return nil, err
	}
	tmpl.DNSNames, tmpl.IPAddresses, tmpl.EmailAddresses, tmpl.URIs = n.dns, n.ips, n.emails, n.uris
	tmpl.BasicConstraintsValid = true
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	if alg, _ := AlgorithmOf(pub); alg == RSA4096 {
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	if s.server {
		tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	if s.client {
		tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	return tmpl, nil
}

func base(cn string, s settings, pub crypto.PublicKey, life time.Duration) (*x509.Certificate, error) {
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	id, err := pki.KeyID(pub)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	subject := pkix.Name{}
	if s.subject != nil {
		subject = *s.subject
	}
	if subject.CommonName == "" {
		subject.CommonName = cn
	}
	now := time.Now()
	return &x509.Certificate{
		SerialNumber: sn,
		Subject:      subject,
		NotBefore:    now.Add(-time.Hour), // clocks a little behind still accept it
		NotAfter:     now.Add(life),
		SubjectKeyId: id,
	}, nil
}

// sign signs tmpl for pub, ending it no later than a does, and checks the
// result as any TLS stack would - the chain to the root, path lengths, name
// constraints - before returning it.
func (a *Authority) sign(tmpl *x509.Certificate, pub crypto.PublicKey) (*x509.Certificate, error) {
	if _, err := AlgorithmOf(pub); err != nil {
		return nil, err
	}
	if !a.Cert.IsCA || a.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("ca: this certificate is not a CA's")
	}
	if tmpl.NotAfter.After(a.Cert.NotAfter) {
		tmpl.NotAfter = a.Cert.NotAfter
	}
	if !time.Now().Before(a.Cert.NotAfter) {
		return nil, fmt.Errorf("ca: %s expired on %s", a.Cert.Subject.CommonName, a.Cert.NotAfter.Format(time.DateOnly))
	}
	if tmpl.IsCA {
		// Verify counts only the CAs between a root and an end certificate:
		// a CA signed beyond its issuer's path length passes it, so it is
		// checked here.
		limit := a.Cert.MaxPathLen
		if limit == 0 && !a.Cert.MaxPathLenZero {
			limit = -1 // no limit
		}
		switch {
		case limit == 0:
			return nil, fmt.Errorf("ca: %s signs end certificates only (path length 0)", a.Cert.Subject.CommonName)
		case limit > 0 && (tmpl.MaxPathLen >= limit || tmpl.MaxPathLen < 0):
			return nil, fmt.Errorf("ca: under %s, a CA's path length is at most %d", a.Cert.Subject.CommonName, limit-1)
		}
	}
	tmpl.SignatureAlgorithm = signatureFor(a.Key)
	der, err := pki.CreateCertificate(tmpl, a.Cert, pub, a.Key) // x509's, and X25519 keys too
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err := a.verify(cert); err != nil {
		return nil, fmt.Errorf("ca: refused - the certificate would not be valid: %w", err)
	}
	return cert, nil
}

// verify checks c's chain through a to the root, as its receiver will.
func (a *Authority) verify(c *x509.Certificate) error {
	_, err := pki.Check(c, pki.Trust{Roots: a.Pool(), Intermediates: a.issuers()})
	return err
}

// ErrRevoked is returned, wrapped, by Check for a certificate this CA
// revoked; match it with errors.Is.
var ErrRevoked = pki.ErrRevoked

// ErrExpired is returned, wrapped, by Check for a certificate - or a CA above
// it - that has expired or is not valid yet; match it with errors.Is.
var ErrExpired = pki.ErrExpired

// Check checks a certificate this CA (or one under it) issued: that it chains
// to the root through this CA's chain and the intermediates in chain (any
// between it and this CA), that it and every certificate above it is valid
// now (ErrExpired), that it is within every Permit on the way, and that
// neither it nor any CA between it and this CA is one this CA revoked
// (ErrRevoked): revoking an intermediate refuses everything under it. It does
// not check what the certificate is for (server or client) or which host it
// names: CheckCert with Usage and Host does. It is the check the certificate's receivers make, with this CA's
// own revocations in place of a published CRL.
//
// Only this CA's revocations are known to it: a certificate an intermediate
// under it revoked, or this CA revoked by the one above it, passes here. To
// check those, give their CRLs to CheckCert, as a receiver does.
//
// A TLS side that has the CRLs but not the CA refuses revoked peers with
// Revocations.
func (a *Authority) Check(c *x509.Certificate, chain ...*x509.Certificate) error {
	return a.check(c, chain, checkSettings{})
}

// CheckCert is Check for a whole Cert: the certificate, through the chain it
// carries (Issue, Sign and LoadCert fill it in), so nothing needs passing
// alongside. It is the same check - the chain to the root, the dates, this
// CA's own revocations at every level (ErrRevoked) - plus the revocation
// lists given with CRL: an intermediate's list refuses the certificates that
// intermediate revoked, which this CA cannot know. A stale list is refused
// (ErrStaleCRL). Intermediates adds CAs the Cert does not carry, as for one
// loaded from a file that holds the certificate alone; without them, such a
// Cert is refused with ErrIncompleteChain. Usage and Host check what the
// certificate is for: without them, any use and any name pass.
//
// It stops at the first problem, in this order: the chain, the dates, the
// revocations, the uses, the hosts.
//
// Taking the holder's chain is safe: every certificate in it must be signed
// by the next, up to this CA's root, so a forged or swapped intermediate is
// refused. The package-level CheckCert is the same check made by a receiver
// that has the root but not the CA.
func (a *Authority) CheckCert(c *Cert, opts ...CheckOption) error {
	if c == nil || c.Leaf == nil {
		return errors.New("ca: no certificate")
	}
	var s checkSettings
	for _, o := range opts {
		if o != nil {
			o(&s)
		}
	}
	chain := append(append([]*x509.Certificate(nil), c.Chain...), s.trust.Intermediates...)
	return a.check(c.Leaf, chain, s)
}

// check is Check and CheckCert: c through chain to this CA's root, with
// this CA's revocations, then the lists, uses and hosts in s.
func (a *Authority) check(c *x509.Certificate, chain []*x509.Certificate, s checkSettings) error {
	if c == nil {
		return errors.New("ca: no certificate")
	}
	inter := append(append([]*x509.Certificate(nil), chain...), a.issuers()...)
	roots := a.Pool()
	path, err := pki.Check(c, pki.Trust{Roots: roots, Intermediates: inter, CRLs: s.trust.CRLs})
	if err != nil {
		return fmt.Errorf("ca: %w", incomplete(err, c, inter))
	}
	// path is c first, the root last: each certificate's issuer follows it.
	for i := 0; i+1 < len(path); i++ {
		if x := path[i]; path[i+1].Equal(a.Cert) && a.IsRevoked(x.SerialNumber) {
			return fmt.Errorf("ca: %w: %q (serial %x)", ErrRevoked, x.Subject.CommonName, x.SerialNumber)
		}
	}
	return s.usesAndHosts(c, roots, inter)
}

// Revoke revokes the certificate with that serial number (x509.Certificate's
// SerialNumber), from now: Check refuses it, IsRevoked says so, and every CRL
// made from now on lists it. Revoking a serial twice changes nothing and is
// not an error; a nil, zero or negative serial is. It does not check that
// this CA issued the serial.
//
// Revocation is kept in memory: Save the CA to keep it, and publish a new CRL
// for clients that check one. Clients that do not check revocation keep
// trusting a revoked certificate until it expires - one reason CertLife is
// short.
func (a *Authority) Revoke(serial *big.Int) error {
	if serial == nil || serial.Sign() <= 0 {
		return errors.New("ca: not a serial number")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.revoked {
		if e.SerialNumber.Cmp(serial) == 0 {
			return nil
		}
	}
	a.revoked = append(a.revoked, x509.RevocationListEntry{SerialNumber: new(big.Int).Set(serial), RevocationTime: time.Now().UTC().Truncate(time.Second)})
	return nil
}

// IsRevoked says whether this CA revoked the serial number (Revoke, or a
// crl.pem that Load read). serial must not be nil.
func (a *Authority) IsRevoked(serial *big.Int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.revoked {
		if e.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}

// CRL makes and signs a certificate revocation list (PEM, "X509 CRL") of
// every certificate this CA revoked, with the time each was revoked: publish
// it where clients look (a web server, a file share), and make a new one
// before it ends. It is current from now for CRLLife (7 days) unless Valid
// says otherwise; other options are ignored. An empty CRL, with nothing
// revoked, is still a valid statement that nothing is.
//
// Each CRL has a number one higher than the last this CA made (Save and Load
// keep the count), so clients can tell the newer of two apart.
func (a *Authority) CRL(opts ...Option) ([]byte, error) {
	s := options(opts)
	life := CRLLife
	if s.life > 0 {
		life = s.life
	}
	a.mu.Lock()
	a.crlNumber++
	now := time.Now().UTC()
	tmpl := &x509.RevocationList{
		Number:                    big.NewInt(a.crlNumber),
		ThisUpdate:                now.Add(-time.Minute),
		NextUpdate:                now.Add(life),
		RevokedCertificateEntries: append([]x509.RevocationListEntry(nil), a.revoked...),
		SignatureAlgorithm:        signatureFor(a.Key),
	}
	a.mu.Unlock()
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, a.Cert, a.Key)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), nil
}

// PEM is the CA's certificate followed by its issuers, up to the root (one
// PEM block each), and its key, as unencrypted PKCS#8 ("PRIVATE KEY"). Treat
// the key as the CA itself: whoever has it can sign as the CA.
func (a *Authority) PEM() (cert, key []byte, err error) {
	key, err = KeyPEM(a.Key)
	return CertPEM(a.issuers()...), key, err
}

// Save writes the CA to dir, making the folders (readable by their owner
// only) if they are missing:
//
//	ca.crt   the CA's certificate, then its issuers up to the root (mode 0644)
//	ca.key   its key, unencrypted PKCS#8 (mode 0600, set before the key is written)
//	crl.pem  a new CRL, once anything is revoked or a CRL was made (mode 0644)
//
// Names and CRLFile change the names, for another tool's layout or for two
// CAs in one directory. crl.pem is how the revocations are kept: Load reads
// them back from it. Writing it makes a new CRL, with the next number.
// openssl reads all three. The key is not encrypted: keep it somewhere only
// the CA's owner can read.
//
// Save replaces only what is this CA's: before anything is written, it
// refuses when the certificate file holds a certificate for other names (a
// renewal, the same names, is replaced), when the key file holds another key
// with no certificate beside it, and when the CRL file is another CA's -
// give Names or CRLFile then.
func (a *Authority) Save(dir string, opts ...FileOption) error {
	f, err := fileNames(dir, certFile, keyFile, opts)
	if err != nil {
		return err
	}
	if f.key == "" {
		return errors.New("ca: a CA needs its key file: Names gave none")
	}
	cert, key, err := a.PEM()
	if err != nil {
		return err
	}
	if err := mayWrite(f.cert, f.key, a.Cert, a.Key); err != nil {
		return err
	}
	if err := mayWriteCRL(f.crl, a.Cert); err != nil {
		return err
	}
	a.mu.Lock()
	has := len(a.revoked) > 0 || a.crlNumber > 0
	a.mu.Unlock()
	if !has {
		f.crl = ""
	}
	if err := makeDirs(f.cert, f.key, f.crl); err != nil {
		return err
	}
	if err := writeFile(f.key, key, 0o600); err != nil {
		return err
	}
	if err := writeFile(f.cert, cert, 0o644); err != nil {
		return err
	}
	if !has {
		return nil
	}
	crl, err := a.CRL()
	if err != nil {
		return err
	}
	return writeFile(f.crl, crl, 0o644)
}

// Load reads a CA Save wrote - or any directory with a ca.crt (the CA's
// certificate first, then its issuers, up to the root) and a ca.key (PKCS#8,
// or the older EC and RSA forms openssl writes, unencrypted), openssl's own
// CA included. Names reads other files: mkcert's, for one, are
// Names("rootCA.pem", "rootCA-key.pem"), and openssl's demoCA's
// Names("cacert.pem", "private/cakey.pem"). If there is a crl.pem (or the
// file CRLFile names), the revocations and the CRL number in it are read
// back too; with none, the CA has revoked nothing. A CA that did revoke
// certificates, loaded without its CRL, forgets them: nothing in the other
// files says a list exists.
//
// It is an error when the certificate or the key is missing or unreadable,
// when the key is not the certificate's, when the certificate is not a
// CA's (LoadCert reads an end certificate), when the key is one this
// package does not accept, and when the CRL is there but is not this CA's.
// It does not check that the CA is still valid: making a certificate with
// an expired CA is the error.
func Load(dir string, opts ...FileOption) (*Authority, error) {
	f, err := fileNames(dir, certFile, keyFile, opts)
	if err != nil {
		return nil, err
	}
	if f.key == "" {
		return nil, errors.New("ca: a CA needs its key file: Names gave none")
	}
	cb, err := os.ReadFile(f.cert) //nolint:gosec // G304: the file the caller names
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	kb, err := os.ReadFile(f.key) //nolint:gosec // G304: the file the caller names
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	certs, err := ParseCerts(cb)
	if err != nil {
		return nil, err
	}
	key, err := ParseKey(kb)
	if err != nil {
		return nil, err
	}
	if !samePublic(certs[0].PublicKey, key.Public()) {
		return nil, fmt.Errorf("ca: %s and %s are not a pair", f.cert, f.key)
	}
	if !certs[0].IsCA {
		return nil, fmt.Errorf("ca: %s is not a CA's certificate: LoadCert reads an end certificate", f.cert)
	}
	a := &Authority{Cert: certs[0], Key: key, Chain: certs[1:]}
	b, err := os.ReadFile(f.crl) //nolint:gosec // G304: the file the caller names
	switch {
	case errors.Is(err, os.ErrNotExist):
		return a, nil
	case err != nil:
		return nil, fmt.Errorf("ca: %w", err)
	}
	crl, err := readCRL(f.crl, b, a.Cert)
	if err != nil {
		return nil, err
	}
	a.revoked = crl.RevokedCertificateEntries
	if crl.Number != nil {
		a.crlNumber = crl.Number.Int64()
	}
	return a, nil
}
