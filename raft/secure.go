package raft

import (
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// NewSecret makes a cluster secret: 32 bytes from crypto/rand, as 43
// characters of URL-safe base64 without padding. Make it once, and give every
// member the same one; anyone with it can join the cluster, read every change
// and propose, so keep it as a password.
func NewSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return base64.RawURLEncoding.EncodeToString(b)
}

// From the secret, every member derives the same certificate authority: its
// Ed25519 key from PBKDF2-SHA256 (600,000 rounds - the TLS handshake shows the
// CA's public key, so a guessable secret must at least be slow to guess), its
// certificate fixed, byte for byte. Each member then makes its own key and a
// certificate the CA signs. A machine without the secret can make neither.
const (
	kdfRounds = 600_000
	kdfSalt   = "github.com/dmartsapp/go-net/raft cluster CA v1"
	certLife  = 365 * 24 * time.Hour
	renewAt   = 30 * 24 * time.Hour // a certificate this close to its end is replaced
)

// security is how members talk: the TLS config of each side, both nil for
// Insecure.
type security struct {
	server, client *tls.Config
}

func secure(cfg Config, id string) (*security, error) {
	switch {
	case cfg.TLS != nil:
		return own(cfg.TLS)
	case cfg.Secret != "":
		if len(cfg.Secret) < 16 {
			return nil, ErrShortSecret
		}
		return fromSecret(cfg.Secret, id)
	case cfg.Insecure:
		return &security{}, nil
	}
	return nil, ErrNoSecurity
}

// clusterCA is the certificate authority the secret makes.
func clusterCA(secret string) (*x509.Certificate, ed25519.PrivateKey, error) {
	seed, err := pbkdf2.Key(sha256.New, secret, []byte(kdfSalt), kdfRounds, ed25519.SeedSize)
	if err != nil {
		return nil, nil, err
	}
	key := ed25519.NewKeyFromSeed(seed)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "go-net raft cluster CA"},
		NotBefore:             time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key) // Ed25519 signs deterministically: no randomness
	if err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(der)
	return ca, key, err
}

func fromSecret(secret, id string) (*security, error) {
	ca, caKey, err := clusterCA(secret)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	m := &minter{ca: ca, key: caKey, id: id}
	if _, err := m.get(); err != nil {
		return nil, err
	}
	return &security{
		server: &tls.Config{
			MinVersion:     tls.VersionTLS13,
			ClientAuth:     tls.RequireAndVerifyClientCert,
			ClientCAs:      pool,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return m.get() },
		},
		client: &tls.Config{
			MinVersion:           tls.VersionTLS13,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return m.get() },
			// Members are known by their CA, not by a name: the chain is
			// checked below, against the cluster CA only.
			InsecureSkipVerify: true, //nolint:gosec // verified in VerifyConnection
			VerifyConnection:   chainTo(pool),
		},
	}, nil
}

// minter makes this member's certificate, and a new one near its end.
type minter struct {
	ca  *x509.Certificate
	key ed25519.PrivateKey
	id  string

	mu   sync.Mutex
	cert *tls.Certificate
}

func (m *minter) get() (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cert != nil && time.Until(m.cert.Leaf.NotAfter) > renewAt {
		return m.cert, nil
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: m.id},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(certLife),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(nil, tmpl, m.ca, pub, m.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	m.cert = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	return m.cert, nil
}

// chainTo checks that the server's certificate chains to a CA in pool, for any
// name.
func chainTo(pool *x509.CertPool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("raft: the member sent no certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots:         pool,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if err != nil {
			return fmt.Errorf("raft: not a member of this cluster: %w", err)
		}
		return nil
	}
}

var errNoCA = errors.New("raft: the TLS config needs RootCAs or ClientCAs: the CA every member's certificate is from")

// own is the TLS of certificates of the program's own.
func own(t *tls.Config) (*security, error) {
	pool := t.RootCAs
	if pool == nil {
		pool = t.ClientCAs
	}
	if pool == nil {
		return nil, errNoCA
	}
	server := t.Clone()
	server.ClientAuth = tls.RequireAndVerifyClientCert
	if server.ClientCAs == nil {
		server.ClientCAs = pool
	}
	client := t.Clone()
	client.RootCAs = pool
	if client.ServerName == "" {
		client.InsecureSkipVerify = true //nolint:gosec // verified in VerifyConnection
		client.VerifyConnection = chainTo(pool)
	}
	for _, c := range []*tls.Config{server, client} {
		if c.MinVersion < tls.VersionTLS12 {
			c.MinVersion = tls.VersionTLS13
		}
	}
	return &security{server: server, client: client}, nil
}
