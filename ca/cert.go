package ca

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

// Cert is an end certificate (or an intermediate made by Sign with AsCA),
// its chain, and its key when it was made here: what Issue and Sign return,
// and what Save and LoadCert write and read. ServerTLS, ClientTLS and
// MutualTLS turn it into a ready tls.Config.
type Cert struct {
	Leaf  *x509.Certificate   // the certificate itself
	Chain []*x509.Certificate // its issuers, nearest first, up to and including the root
	Key   crypto.Signer       // its private key; nil for a certificate signed from a request
}

// Root is the certificate of the root CA the certificate chains to: the last
// of Chain, or nil when Chain is empty.
func (c *Cert) Root() *x509.Certificate {
	if len(c.Chain) == 0 {
		return nil
	}
	return c.Chain[len(c.Chain)-1]
}

// PEM is the certificate followed by its chain, the root last (one PEM block
// each), and its key as unencrypted PKCS#8 ("PRIVATE KEY") - nil, with no
// error, when the Cert has no key. nginx, HAProxy and most servers take
// the certificate file as it is (the root in it does no harm); for kubectl,
// the certificate and key go in client-certificate-data and client-key-data,
// base64-encoded.
func (c *Cert) PEM() (cert, key []byte, err error) {
	cert = CertPEM(append([]*x509.Certificate{c.Leaf}, c.Chain...)...)
	if c.Key != nil {
		key, err = KeyPEM(c.Key)
	}
	return cert, key, err
}

// Save writes the certificate and its chain, as PEM gives them, to
// dir/cert.crt (mode 0644) and, when the Cert has a key, the key to
// dir/cert.key (unencrypted PKCS#8, mode 0600, set before the key is
// written), making the folders (readable by their owner only) if they are
// missing. Names gives other names - needed for a second certificate in
// the same directory, as Save replaces only what is this certificate's:
// before anything is written, it refuses when the certificate file holds a
// certificate for other names (a renewal, the same names, is replaced), and
// when the key file holds another key with no certificate beside it.
//
// A certificate signed from a request has no key here, and is written
// alone; one with a key needs a key file, so Names with an empty key name
// is an error for it. A certificate has no CRL: CRLFile is an error.
func (c *Cert) Save(dir string, opts ...FileOption) error {
	f, err := fileNames(dir, leafCertFile, leafKeyFile, opts)
	if err != nil {
		return err
	}
	if f.crlNamed {
		return errors.New("ca: a certificate has no CRL: CRLFile is for a CA")
	}
	if c.Key != nil && f.key == "" {
		return errors.New("ca: the certificate has a key: Names must name its file")
	}
	cert, key, err := c.PEM()
	if err != nil {
		return err
	}
	if err := mayWrite(f.cert, f.key, c.Leaf, c.Key); err != nil {
		return err
	}
	if key == nil {
		f.key = ""
	}
	if err := makeDirs(f.cert, f.key); err != nil {
		return err
	}
	if key != nil {
		if err := writeFile(f.key, key, 0o600); err != nil {
			return err
		}
	}
	return writeFile(f.cert, cert, 0o644)
}

// LoadCert reads what Cert.Save wrote - or another tool's files, with
// Names: dir/cert.crt (the certificate first, then its chain) and, if it
// is there, dir/cert.key, which must be the certificate's key. A key file
// Names gives must be there; Names with an empty key name reads the
// certificate alone. It refuses a CA's certificate (Load reads a CA), and
// CRLFile. It does not verify the chain or the dates: Authority.CheckCert
// does.
func LoadCert(dir string, opts ...FileOption) (*Cert, error) {
	f, err := fileNames(dir, leafCertFile, leafKeyFile, opts)
	if err != nil {
		return nil, err
	}
	if f.crlNamed {
		return nil, errors.New("ca: a certificate has no CRL: CRLFile is for a CA")
	}
	cb, err := os.ReadFile(f.cert) //nolint:gosec // G304: the file the caller names
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	certs, err := ParseCerts(cb)
	if err != nil {
		return nil, err
	}
	if certs[0].IsCA {
		return nil, fmt.Errorf("ca: %s is a CA's certificate: Load reads a CA", f.cert)
	}
	c := &Cert{Leaf: certs[0], Chain: certs[1:]}
	if f.key == "" {
		return c, nil
	}
	kb, err := os.ReadFile(f.key) //nolint:gosec // G304: the file the caller names
	if errors.Is(err, os.ErrNotExist) && !f.named {
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	if c.Key, err = ParseKey(kb); err != nil {
		return nil, err
	}
	if !samePublic(c.Leaf.PublicKey, c.Key.Public()) {
		return nil, fmt.Errorf("ca: %s and %s are not a pair", f.cert, f.key)
	}
	return c, nil
}

var errNoKey = errors.New("ca: the certificate has no key here: it was signed from a request")

// TLS is the certificate for crypto/tls: the certificate and the
// intermediates, in the order a TLS peer sends them (the root left out: the
// other side has it), with the key. It is an error when the Cert has no key.
func (c *Cert) TLS() (tls.Certificate, error) {
	if c.Key == nil {
		return tls.Certificate{}, errNoKey
	}
	chain := [][]byte{c.Leaf.Raw}
	for _, x := range c.Chain {
		if x != c.Root() {
			chain = append(chain, x.Raw)
		}
	}
	return tls.Certificate{Certificate: chain, PrivateKey: c.Key, Leaf: c.Leaf}, nil
}

func (c *Cert) pool() *x509.CertPool {
	p := x509.NewCertPool()
	if r := c.Root(); r != nil {
		p.AddCert(r)
	}
	return p
}

// minVersion is TLS 1.3 for ML-DSA, which TLS 1.2 cannot carry; TLS 1.2
// otherwise.
func (c *Cert) minVersion() uint16 {
	if _, ok := c.Leaf.PublicKey.(*mldsa.PublicKey); ok {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// ServerTLS is a new TLS server config that shows this certificate (and its
// intermediates), accepting TLS 1.2 and later - 1.3 only for an ML-DSA key,
// which TLS 1.2 cannot carry. It asks for no client certificate: MutualTLS
// does. It panics if the Cert has no key (one signed from a request); TLS
// returns an error instead.
//
//	srv := &http.Server{Addr: ":443", TLSConfig: cert.ServerTLS()}
//	err := srv.ListenAndServeTLS("", "")
func (c *Cert) ServerTLS() *tls.Config {
	tc := c.must()
	return &tls.Config{Certificates: []tls.Certificate{tc}, MinVersion: c.minVersion()}
}

// ClientTLS is a new TLS client config that trusts this certificate's root,
// and only it - not the system's roots - accepting TLS 1.2 and later (1.3
// only for an ML-DSA key). When the Cert has a key, it shows the certificate
// to a server that asks for one. The server's name is checked against the
// host the client dials, as always; set ServerName to dial by another.
//
//	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cert.ClientTLS()}}
func (c *Cert) ClientTLS() *tls.Config {
	cfg := &tls.Config{RootCAs: c.pool(), MinVersion: c.minVersion()}
	if c.Key != nil {
		cfg.Certificates = []tls.Certificate{c.must()}
	}
	return cfg
}

// MutualTLS is a new config for either side of mutual TLS - go-net's raft
// takes it as Config.TLS: it shows this certificate, trusts only its root,
// and, as a server, requires every client to show a certificate from that
// root (tls.RequireAndVerifyClientCert). TLS 1.2 and later (1.3 only for an
// ML-DSA key). It panics if the Cert has no key.
//
// Any certificate from the root is accepted, revoked ones too: to refuse
// revoked peers, set VerifyConnection to a Revocations' method. To admit
// only some (by name, organisation or a Kubernetes-style group), check the
// peer's certificate in VerifyConnection or in the handler
// (r.TLS.PeerCertificates) - not in VerifyPeerCertificate, which Go skips
// when a session is resumed.
func (c *Cert) MutualTLS() *tls.Config {
	p := c.pool()
	return &tls.Config{
		Certificates: []tls.Certificate{c.must()},
		RootCAs:      p,
		ClientCAs:    p,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   c.minVersion(),
	}
}

func (c *Cert) must() tls.Certificate {
	tc, err := c.TLS()
	if err != nil {
		panic(err)
	}
	return tc
}
