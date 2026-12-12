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
	"path/filepath"
	"sync"
	"time"
)

// Authority is a CA - a root, or an intermediate - and its key.
type Authority struct {
	Cert  *x509.Certificate
	Key   crypto.Signer
	Chain []*x509.Certificate // its issuers, up to the root; empty for a root

	mu        sync.Mutex
	revoked   []x509.RevocationListEntry
	crlNumber int64
}

// NewRoot makes a root CA: a self-signed certificate called name, with a new
// key - ECDSA P-384, valid RootLife, allowing one intermediate below it -
// unless Key, Valid, MaxPathLen, Permit or Subject say otherwise.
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

// NewIntermediate makes an intermediate CA under a, with a new key - ECDSA
// P-384, valid IntermediateLife, signing end certificates only - unless the
// options say otherwise.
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
// new key: ECDSA P-256, valid CertLife, for TLS servers and clients, unless
// the options say otherwise. name is also the subject's common name, unless
// Subject gives one.
//
// A certificate for clients only (ClientOnly) may be for an identity that is
// not a host name, an address, an email address or a URI - a Kubernetes user
// such as "system:node:worker1": that name is then the common name only, and
// the certificate needs no other. Kubernetes reads the user from the common
// name and the groups from the organisations (Subject).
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

// Sign signs a certificate request (PEM or DER), made elsewhere with a key
// that never leaves there - after checking it: its signature, that its key is
// one this package accepts, that its names are well formed, and that this CA
// may sign for them. From the request it takes the subject, the names and the
// key, and nothing else: the CA decides the rest. With AsCA it makes an
// intermediate CA; otherwise an end certificate (Valid, ServerOnly,
// ClientOnly and Also apply).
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

// Root is the root CA at the top of a's chain - a itself, for a root.
func (a *Authority) Root() *x509.Certificate {
	if len(a.Chain) == 0 {
		return a.Cert
	}
	return a.Chain[len(a.Chain)-1]
}

// Pool is a pool holding the root: what a client or server that trusts this
// CA's certificates needs.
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
	id, err := keyID(pub)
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Cert, pub, a.Key)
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

// verify checks c's chain through a to the root.
func (a *Authority) verify(c *x509.Certificate) error {
	inter := x509.NewCertPool()
	for _, x := range a.issuers() {
		if x != a.Root() {
			inter.AddCert(x)
		}
	}
	_, err := c.Verify(x509.VerifyOptions{
		Roots:         a.Pool(),
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

// ErrRevoked is returned by Check for a certificate this CA revoked.
var ErrRevoked = errors.New("ca: the certificate is revoked")

// Check checks a certificate this CA (or one under it) issued: that it chains
// to the root, is valid now, and - if this CA signed it - is not revoked.
// chain is any intermediates between it and this CA.
func (a *Authority) Check(c *x509.Certificate, chain ...*x509.Certificate) error {
	inter := x509.NewCertPool()
	for _, x := range append(chain, a.issuers()...) {
		if x != a.Root() {
			inter.AddCert(x)
		}
	}
	if _, err := c.Verify(x509.VerifyOptions{Roots: a.Pool(), Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	if c.CheckSignatureFrom(a.Cert) == nil && a.IsRevoked(c.SerialNumber) {
		return ErrRevoked
	}
	return nil
}

// Revoke revokes the certificate with that serial number, from now: the next
// CRL lists it.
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

// IsRevoked says whether this CA revoked the serial number.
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

// CRL makes and signs a certificate revocation list of every certificate
// this CA revoked, as PEM, valid CRLLife unless Valid says: publish it, and
// make a new one before it ends. Each has a number one higher than the last.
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

// PEM is the CA's certificate - followed by its issuers, up to the root - and
// its key, as PKCS#8.
func (a *Authority) PEM() (cert, key []byte, err error) {
	key, err = KeyPEM(a.Key)
	return CertPEM(a.issuers()...), key, err
}

// The files Save writes and Load reads.
const (
	certFile = "ca.crt"
	keyFile  = "ca.key"
	crlFile  = "crl.pem"
)

// Save writes the CA to dir: ca.crt (the certificate and its issuers), ca.key
// (the key, readable by its owner only) and, once anything is revoked,
// crl.pem (a fresh CRL, which also keeps the revocations). All openssl reads.
func (a *Authority) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	cert, key, err := a.PEM()
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, keyFile), key, 0o600); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, certFile), cert, 0o644); err != nil {
		return err
	}
	a.mu.Lock()
	has := len(a.revoked) > 0 || a.crlNumber > 0
	a.mu.Unlock()
	if !has {
		return nil
	}
	crl, err := a.CRL()
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, crlFile), crl, 0o644); err != nil {
		return err
	}
	return nil
}

// Load reads a CA Save wrote - or any directory with a ca.crt (the CA's
// certificate first, then its issuers) and a ca.key, openssl's included.
func Load(dir string) (*Authority, error) {
	cb, err := os.ReadFile(filepath.Join(dir, certFile))
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	kb, err := os.ReadFile(filepath.Join(dir, keyFile))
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
	pub, ok := certs[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(key.Public()) {
		return nil, fmt.Errorf("ca: %s and %s are not a pair", certFile, keyFile)
	}
	if !certs[0].IsCA {
		return nil, fmt.Errorf("ca: %s is not a CA's certificate", certFile)
	}
	a := &Authority{Cert: certs[0], Key: key, Chain: certs[1:]}
	if b, err := os.ReadFile(filepath.Join(dir, crlFile)); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("ca: %s holds no CRL", crlFile)
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ca: %s: %w", crlFile, err)
		}
		if err := crl.CheckSignatureFrom(a.Cert); err != nil {
			return nil, fmt.Errorf("ca: %s is not this CA's: %w", crlFile, err)
		}
		a.revoked = crl.RevokedCertificateEntries
		if crl.Number != nil {
			a.crlNumber = crl.Number.Int64()
		}
	}
	return a, nil
}
