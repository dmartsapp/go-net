// Package pki is what go-net's ca and wg share: the keys they accept, PEM,
// and the check a certificate's receiver makes - its chain, its validity and
// its issuers' published revocation lists. With one base, a certificate is
// valid by one definition on both sides: ca checks what it issues with the
// code wg checks what it receives with.
//
// It is internal: only go-net's own modules may import it, and its API may
// change in any release. ca and wg keep their own exported names over it.
// Its errors carry no prefix: each module adds its own ("ca: ", "wg: "), and
// errors.Is matches ErrWeakKey, ErrRevoked, ErrExpired and ErrStaleCRL through
// it.
//
// It needs no privileges and nothing outside the standard library.
package pki

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

// Algorithm is a kind of key. Every one but X25519 signs; X25519 is for key
// agreement only (WireGuard's key), so it is an end certificate's key and
// never a CA's.
type Algorithm int

// The keys made and accepted.
const (
	P256    Algorithm = iota + 1 // ECDSA P-256, signing with SHA-256
	P384                         // ECDSA P-384, signing with SHA-384
	P521                         // ECDSA P-521, signing with SHA-512
	Ed25519                      // Ed25519
	MLDSA65                      // ML-DSA-65 (FIPS 204)
	MLDSA87                      // ML-DSA-87 (FIPS 204)
	RSA4096                      // RSA 4096 bits (3072 and up accepted), signing with SHA-384
	X25519                       // X25519: key agreement only, it cannot sign
)

var names = map[Algorithm]string{
	P256: "ECDSA P-256", P384: "ECDSA P-384", P521: "ECDSA P-521", Ed25519: "Ed25519",
	MLDSA65: "ML-DSA-65", MLDSA87: "ML-DSA-87", RSA4096: "RSA-4096", X25519: "X25519",
}

// String names the algorithm as openssl does ("ECDSA P-256", "X25519", ...);
// "unknown algorithm" for any other value.
func (a Algorithm) String() string {
	if n, ok := names[a]; ok {
		return n
	}
	return "unknown algorithm"
}

// Signs says whether a key of a can sign: every algorithm but X25519.
func (a Algorithm) Signs() bool { return a >= P256 && a <= RSA4096 }

// ParseAlgorithm reads an algorithm's name in any case, with or without
// spaces, hyphens, underscores or the word "ECDSA": "P256", "p-256" and
// "ECDSA P-256" are all P256.
func ParseAlgorithm(name string) (Algorithm, error) {
	norm := strings.NewReplacer("ecdsa", "", " ", "", "-", "", "_", "")
	for a, s := range names {
		if norm.Replace(strings.ToLower(name)) == norm.Replace(strings.ToLower(s)) {
			return a, nil
		}
	}
	return 0, fmt.Errorf("no algorithm %q: P256, P384, P521, Ed25519, MLDSA65, MLDSA87, RSA4096 or X25519", name)
}

// ErrWeakKey is a key that is not accepted: RSA under 3072 bits, a curve other
// than P-256, P-384 and P-521, ML-DSA-44, or a kind not known (DSA, ...).
var ErrWeakKey = errors.New("a key that is not accepted (RSA under 3072 bits, another curve, ML-DSA-44, or unknown)")

// AlgorithmOf says what a public key is, and whether it is accepted
// (ErrWeakKey if not). An RSA key of 3072 bits or more is reported as
// RSA4096; an X25519 key (*ecdh.PublicKey) as X25519.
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
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return X25519, nil
		}
	}
	return 0, ErrWeakKey
}

// NewKey makes a private key that signs, of algorithm a. X25519 is not made
// here: it cannot sign (WireGuard makes its own).
func NewKey(a Algorithm) (crypto.Signer, error) {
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
	case X25519:
		return nil, errors.New("X25519 is for key agreement: it cannot sign, so it is never made as a signing key")
	}
	return nil, fmt.Errorf("%d is not an algorithm that is made", a)
}

// SignatureFor is how key signs: the strongest hash its kind pairs with
// (SHA-384 for RSA); 0 lets x509 choose (the curve's own, Ed25519, ML-DSA).
func SignatureFor(key crypto.Signer) x509.SignatureAlgorithm {
	if _, ok := key.Public().(*rsa.PublicKey); ok {
		return x509.SHA384WithRSA
	}
	return x509.UnknownSignatureAlgorithm
}

// KeyID is a key's identifier: SHA-256 of its public key info, truncated to
// 160 bits (RFC 7093).
func KeyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:20], nil
}
