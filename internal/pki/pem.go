package pki

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// KeyPEM encodes a private key as unencrypted PKCS#8 PEM ("PRIVATE KEY"), as
// openssl writes and reads it. ML-DSA keys are written as their 32-byte seed.
func KeyPEM(key crypto.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKey reads the first private key in PEM: PKCS#8 ("PRIVATE KEY"), or the
// older "EC PRIVATE KEY" and "RSA PRIVATE KEY" openssl may have written;
// other blocks are skipped. ML-DSA keys may be seed-only or, as openssl
// writes them, seed and expanded key, which must agree. Encrypted keys are
// not read. It is an error when there is no key, when it is malformed, and
// when it is not accepted (ErrWeakKey). An X25519 key (*ecdh.PrivateKey) is
// read too: the caller decides whether it needs one that signs.
func ParseKey(b []byte) (crypto.PrivateKey, error) {
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return nil, errors.New("no private key in the PEM")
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
			return nil, err
		}
		p, ok := k.(interface{ Public() crypto.PublicKey })
		if !ok {
			return nil, ErrWeakKey
		}
		if _, err := AlgorithmOf(p.Public()); err != nil {
			return nil, err
		}
		return k, nil
	}
}

// CertPEM encodes certificates as PEM ("CERTIFICATE"), one block after the
// other in the order given. No certificates give an empty result.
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
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate in the PEM")
	}
	return out, nil
}

// ParseCRL reads a certificate revocation list: the first "X509 CRL" block of
// PEM, or DER. It does not check whose it is: Check matches a CRL to the
// issuer that signed it.
func ParseCRL(b []byte) (*x509.RevocationList, error) {
	rest := b
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "X509 CRL" {
			return x509.ParseRevocationList(block.Bytes)
		}
	}
	if len(b) > 0 && b[0] == 0x30 { // DER: a SEQUENCE
		return x509.ParseRevocationList(b)
	}
	return nil, errors.New("no revocation list (X509 CRL) in it")
}
