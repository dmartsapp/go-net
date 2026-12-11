package ca

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Cert is an end certificate (or an intermediate made by Sign), its chain,
// and its key when it was made here.
type Cert struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate // its issuers, up to and including the root
	Key   crypto.Signer       // nil for a certificate signed from a request
}

// Root is the root CA the certificate chains to.
func (c *Cert) Root() *x509.Certificate {
	if len(c.Chain) == 0 {
		return nil
	}
	return c.Chain[len(c.Chain)-1]
}

// PEM is the certificate followed by its chain (the root last), and its key as
// PKCS#8 - nil for a certificate signed from a request.
func (c *Cert) PEM() (cert, key []byte, err error) {
	cert = CertPEM(append([]*x509.Certificate{c.Leaf}, c.Chain...)...)
	if c.Key != nil {
		key, err = KeyPEM(c.Key)
	}
	return cert, key, err
}

// Save writes name.crt (the certificate and its chain) and, with a key,
// name.key (readable by its owner only) to dir.
func (c *Cert) Save(dir, name string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	cert, key, err := c.PEM()
	if err != nil {
		return err
	}
	if key != nil {
		if err := writeFile(filepath.Join(dir, name+".key"), key, 0o600); err != nil {
			return err
		}
	}
	if err := writeFile(filepath.Join(dir, name+".crt"), cert, 0o644); err != nil {
		return err
	}
	return nil
}

// LoadCert reads what Save wrote: dir/name.crt and, if there, dir/name.key.
func LoadCert(dir, name string) (*Cert, error) {
	cb, err := os.ReadFile(filepath.Join(dir, name+".crt"))
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	certs, err := ParseCerts(cb)
	if err != nil {
		return nil, err
	}
	c := &Cert{Leaf: certs[0], Chain: certs[1:]}
	kb, err := os.ReadFile(filepath.Join(dir, name+".key"))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	if c.Key, err = ParseKey(kb); err != nil {
		return nil, err
	}
	pub, ok := c.Leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(c.Key.Public()) {
		return nil, fmt.Errorf("ca: %s.crt and %s.key are not a pair", name, name)
	}
	return c, nil
}

var errNoKey = errors.New("ca: the certificate has no key here: it was signed from a request")

// TLS is the certificate for crypto/tls: the certificate, the intermediates
// (the root left out, as clients have it), and the key.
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

// ServerTLS is a TLS server's config with this certificate. It panics if
// the certificate has no key (one signed from a request): use TLS for those.
func (c *Cert) ServerTLS() *tls.Config {
	tc := c.must()
	return &tls.Config{Certificates: []tls.Certificate{tc}, MinVersion: c.minVersion()}
}

// ClientTLS is a TLS client's config that trusts this certificate's root,
// and shows this certificate when the server asks for one.
func (c *Cert) ClientTLS() *tls.Config {
	cfg := &tls.Config{RootCAs: c.pool(), MinVersion: c.minVersion()}
	if c.Key != nil {
		cfg.Certificates = []tls.Certificate{c.must()}
	}
	return cfg
}

// MutualTLS is a config for either side of mutual TLS - go-net's raft takes
// it as Config.TLS: it shows this certificate, and takes only peers with a
// certificate from the same root.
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
