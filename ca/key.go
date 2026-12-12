package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// NewKey makes a private key: ECDSA P-256 unless Key says otherwise (other
// options are ignored). Use it with NewRequest, so the key never leaves the
// machine that uses it; KeyPEM writes it out.
func NewKey(opts ...Option) (crypto.Signer, error) {
	return newKey(options(opts).alg, P256)
}

func newKey(a, def Algorithm) (crypto.Signer, error) {
	if a == 0 {
		a = def
	}
	switch a {
	case P256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case P384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case P521:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case Ed25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	case RSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return nil, fmt.Errorf("ca: %d is not an algorithm this package makes", a)
}

// ErrWeakKey is returned for a key this package does not accept: RSA under
// 3072 bits, a curve other than P-256, P-384 and P-521, ML-DSA-44, or a kind
// it does not know (DSA, X25519, ...). AlgorithmOf, ParseKey, NewRequest,
// Sign and every function that signs return it; match it with errors.Is.
var ErrWeakKey = errors.New("ca: a key this CA does not accept (RSA under 3072 bits, another curve, ML-DSA-44, or unknown)")

// AlgorithmOf says what a public key is (crypto.Signer's Public(), or
// x509.Certificate's PublicKey), and whether it is one this package accepts:
// ErrWeakKey if not. An RSA key of 3072 bits or more is accepted and reported
// as RSA4096.
func AlgorithmOf(pub crypto.PublicKey) (Algorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return P256, nil
		case elliptic.P384():
			return P384, nil
		case elliptic.P521():
			return P521, nil
		}
	case ed25519.PublicKey:
		return Ed25519, nil
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA65():
			return MLDSA65, nil
		case mldsa.MLDSA87():
			return MLDSA87, nil
		}
	case *rsa.PublicKey:
		if k.N.BitLen() >= 3072 {
			return RSA4096, nil // 3072 bits and up: taken, as legacy
		}
	}
	return 0, ErrWeakKey
}

// signatureFor is how a key of a signs: the strongest hash its kind pairs
// with; 0 lets x509 choose (the curve's own, Ed25519, ML-DSA).
func signatureFor(key crypto.Signer) x509.SignatureAlgorithm {
	if _, ok := key.Public().(*rsa.PublicKey); ok {
		return x509.SHA384WithRSA
	}
	return x509.UnknownSignatureAlgorithm
}

// keyID is a key's identifier: SHA-256 of its public key, truncated to 160
// bits (RFC 7093).
func keyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:20], nil
}

// KeyPEM encodes a private key as unencrypted PKCS#8 PEM ("PRIVATE KEY"), as
// openssl writes and reads it. ML-DSA keys are written as their 32-byte seed.
// It is an error for a key x509 cannot encode.
func KeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKey reads the first private key in PEM: PKCS#8 ("PRIVATE KEY"), or the
// older "EC PRIVATE KEY" and "RSA PRIVATE KEY" openssl may have written; other
// blocks (certificates, parameters) are skipped. ML-DSA keys may be seed-only
// or, as openssl writes them, seed and expanded key, which must agree.
// Encrypted keys are not read: decrypt them first (openssl pkey). It is an
// error when there is no key, when it is malformed, and when it is one this
// package does not accept (ErrWeakKey).
func ParseKey(b []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return nil, errors.New("ca: no private key in the PEM")
		}
		var k any
		var err error
		switch block.Type {
		case "PRIVATE KEY":
			k, err = parsePKCS8(block.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("ca: %w", err)
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("ca: the key cannot sign")
		}
		if _, err := AlgorithmOf(s.Public()); err != nil {
			return nil, err
		}
		return s, nil
	}
}

// CertPEM encodes certificates as PEM ("CERTIFICATE"), one block after the
// other in the order given - a certificate then its chain, as servers expect
// them. No certificates give an empty result.
func CertPEM(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// ParseCerts reads every certificate in PEM, in order, skipping other blocks
// (keys, CRLs). It is an error when there is none, or one is malformed.
func ParseCerts(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ca: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("ca: no certificate in the PEM")
	}
	return out, nil
}
