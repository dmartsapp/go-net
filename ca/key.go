package ca

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/dmartsapp/go-net/internal/pki"
)

// NewKey makes a private key: ECDSA P-256 unless Key says otherwise (other
// options are ignored). Use it with NewRequest, so the key never leaves the
// machine that uses it; KeyPEM writes it out. X25519 is not made here: it
// cannot sign (see IssueFor).
func NewKey(opts ...Option) (crypto.Signer, error) {
	return newKey(options(opts).alg, P256)
}

func newKey(a, def Algorithm) (crypto.Signer, error) {
	if a == 0 {
		a = def
	}
	if a == X25519 {
		return nil, errors.New("ca: X25519 is for key agreement and cannot sign: an X25519 key is made elsewhere (WireGuard's, for one) and certified with IssueFor")
	}
	k, err := pki.NewKey(pki.Algorithm(a))
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return k, nil
}

// ErrWeakKey is returned for a key this package does not accept: RSA under
// 3072 bits, a curve other than P-256, P-384 and P-521, ML-DSA-44, or a kind
// it does not know (DSA, ...). AlgorithmOf, ParseKey, NewRequest, Sign,
// IssueFor and every function that signs return it, wrapped; match it with
// errors.Is.
var ErrWeakKey = pki.ErrWeakKey

// AlgorithmOf says what a public key is (crypto.Signer's Public(), or
// x509.Certificate's PublicKey), and whether it is one this package accepts:
// ErrWeakKey if not. An RSA key of 3072 bits or more is accepted and reported
// as RSA4096; an X25519 key (*ecdh.PublicKey) as X25519.
func AlgorithmOf(pub crypto.PublicKey) (Algorithm, error) {
	a, err := pki.AlgorithmOf(pub)
	if err != nil {
		return 0, fmt.Errorf("ca: %w", err)
	}
	return Algorithm(a), nil
}

// signatureFor is how key signs: the strongest hash its kind pairs with; 0
// lets x509 choose (the curve's own, Ed25519, ML-DSA).
func signatureFor(key crypto.Signer) x509.SignatureAlgorithm { return pki.SignatureFor(key) }

// KeyPEM encodes a private key as unencrypted PKCS#8 PEM ("PRIVATE KEY"), as
// openssl writes and reads it. ML-DSA keys are written as their 32-byte seed.
// It is an error for a key x509 cannot encode.
func KeyPEM(key crypto.Signer) ([]byte, error) {
	b, err := pki.KeyPEM(key)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return b, nil
}

// ParseKey reads the first private key in PEM: PKCS#8 ("PRIVATE KEY"), or the
// older "EC PRIVATE KEY" and "RSA PRIVATE KEY" openssl may have written; other
// blocks (certificates, parameters) are skipped. ML-DSA keys may be seed-only
// or, as openssl writes them, seed and expanded key, which must agree.
// Encrypted keys are not read: decrypt them first (openssl pkey). It is an
// error when there is no key, when it is malformed, when it cannot sign (an
// X25519 key), and when it is one this package does not accept (ErrWeakKey).
func ParseKey(b []byte) (crypto.Signer, error) {
	k, err := pki.ParseKey(b)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("ca: the key cannot sign")
	}
	return s, nil
}

// CertPEM encodes certificates as PEM ("CERTIFICATE"), one block after the
// other in the order given - a certificate then its chain, as servers expect
// them. No certificates give an empty result.
func CertPEM(certs ...*x509.Certificate) []byte { return pki.CertPEM(certs...) }

// ParseCerts reads every certificate in PEM, in order, skipping other blocks
// (keys, CRLs). It is an error when there is none, or one is malformed.
func ParseCerts(b []byte) ([]*x509.Certificate, error) {
	c, err := pki.ParseCerts(b)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return c, nil
}
