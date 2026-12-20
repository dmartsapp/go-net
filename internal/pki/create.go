package pki

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// CreateCertificate is x509.CreateCertificate that also takes an X25519 key
// (*ecdh.PublicKey) as the certificate's key, which x509 refuses ("unsupported
// public key type"). For one, the certificate is made with a stand-in key,
// the stand-in's subject public key info is swapped for the X25519 key's, and
// the result is signed again with priv, by the same signature algorithm. The
// template's SubjectKeyId should be set (KeyID of pub): x509 would compute it
// from the stand-in. Any other key goes to x509.CreateCertificate as it is.
// It returns the certificate's DER; the signature is checked against parent's
// key before it is returned.
func CreateCertificate(template, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) ([]byte, error) {
	x, ok := pub.(*ecdh.PublicKey)
	if !ok {
		return x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	}
	if x.Curve() != ecdh.X25519() {
		return nil, ErrWeakKey
	}
	if len(template.SubjectKeyId) == 0 {
		return nil, errors.New("an X25519 certificate's template needs its SubjectKeyId")
	}
	standIn, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &standIn.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	made, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(x)
	if err != nil {
		return nil, err
	}
	// TBSCertificate: [0] version, serial, signature, issuer, validity,
	// subject, subjectPublicKeyInfo, then the optional parts.
	var tbs []asn1.RawValue
	if rest, err := asn1.Unmarshal(made.RawTBSCertificate, &tbs); err != nil || len(rest) > 0 {
		return nil, errors.New("x509 made a certificate body that does not read back")
	}
	i := 5
	if len(tbs) > 0 && tbs[0].Class == asn1.ClassContextSpecific && tbs[0].Tag == 0 {
		i = 6
	}
	if len(tbs) <= i || !bytes0x30(tbs[i].FullBytes) {
		return nil, errors.New("x509 made a certificate body without a public key where it belongs")
	}
	tbs[i] = asn1.RawValue{FullBytes: spki}
	body, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, err
	}
	hash, err := hashOf(made.SignatureAlgorithm)
	if err != nil {
		return nil, err
	}
	sig, err := crypto.SignMessage(priv, rand.Reader, body, hash)
	if err != nil {
		return nil, err
	}
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return nil, err
	}
	outer.TBS = asn1.RawValue{FullBytes: body}
	outer.Sig = asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}
	out, err := asn1.Marshal(outer)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(out)
	if err != nil {
		return nil, err
	}
	if err := c.CheckSignatureFrom(parent); err != nil {
		return nil, fmt.Errorf("the certificate, signed again for its X25519 key: %w", err)
	}
	return out, nil
}

func bytes0x30(b []byte) bool { return len(b) > 0 && b[0] == 0x30 }

// hashOf is the hash a signature algorithm signs through; 0 for those that
// sign the message itself (Ed25519, ML-DSA). PSS is not used here.
func hashOf(a x509.SignatureAlgorithm) (crypto.Hash, error) {
	switch a {
	case x509.ECDSAWithSHA256, x509.SHA256WithRSA:
		return crypto.SHA256, nil
	case x509.ECDSAWithSHA384, x509.SHA384WithRSA:
		return crypto.SHA384, nil
	case x509.ECDSAWithSHA512, x509.SHA512WithRSA:
		return crypto.SHA512, nil
	case x509.PureEd25519, x509.MLDSA65, x509.MLDSA87:
		return 0, nil
	}
	return 0, fmt.Errorf("signing an X25519 certificate with %s is not done", a)
}
