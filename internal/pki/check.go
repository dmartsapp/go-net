package pki

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// The ways Check refuses a certificate that is otherwise well formed; match
// them with errors.Is.
var (
	// ErrRevoked is a certificate on its issuer's revocation list.
	ErrRevoked = errors.New("the certificate is revoked")

	// ErrExpired is a certificate - or one of its issuers - outside its
	// validity: expired, or not valid yet.
	ErrExpired = errors.New("the certificate is not valid now")

	// ErrStaleCRL is a revocation list given for one of the issuers that is
	// past its next update: a newer one should have been published, so this
	// one cannot say the certificate is not revoked.
	ErrStaleCRL = errors.New("the revocation list is out of date")
)

// Trust is what a certificate is checked against.
type Trust struct {
	// Roots are the root CAs trusted. Required.
	Roots *x509.CertPool

	// Intermediates are CAs between a root and the certificate - what the
	// certificate's holder sends with it.
	Intermediates []*x509.Certificate

	// CRLs are the issuers' published revocation lists. A CRL applies to the
	// issuer whose name it carries and whose key signed it; one that applies
	// to no issuer in the chain is ignored. An issuer with no CRL here is not
	// checked for revocation.
	CRLs []*x509.RevocationList

	// Now is the time to check at; zero means now.
	Now time.Time
}

// Check checks a certificate as its receiver does: that it chains to one of
// t.Roots through t.Intermediates, that it and every certificate above it
// are valid at t.Now (ErrExpired), and that no CRL of its issuers lists it or
// any CA between it and the root (ErrRevoked) - and that each of those CRLs
// is current (ErrStaleCRL). Any key usage passes: what the certificate is for
// is the caller's to check. It returns the chain it checked, the certificate
// first and the root last.
func Check(c *x509.Certificate, t Trust) ([]*x509.Certificate, error) {
	if c == nil {
		return nil, errors.New("no certificate")
	}
	if t.Roots == nil {
		return nil, errors.New("no roots to check against")
	}
	now := t.Now
	if now.IsZero() {
		now = time.Now()
	}
	if err := within(c, now); err != nil {
		return nil, err
	}
	inter := x509.NewCertPool()
	for _, x := range t.Intermediates {
		inter.AddCert(x)
	}
	chains, err := c.Verify(x509.VerifyOptions{
		Roots:         t.Roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   now,
	})
	if err != nil {
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
			for _, x := range t.Intermediates {
				if e := within(x, now); e != nil {
					return nil, e
				}
			}
			return nil, fmt.Errorf("%w: %w", ErrExpired, err)
		}
		return nil, err
	}
	// Every chain the certificate has is checked; the first with nothing
	// revoked on it is the answer, and if none is clear, the first refusal.
	var first error
	for _, chain := range chains {
		err := revoked(chain, t.CRLs, now)
		if err == nil {
			return chain, nil
		}
		if first == nil {
			first = err
		}
	}
	return nil, first
}

func within(c *x509.Certificate, now time.Time) error {
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return fmt.Errorf("%w: %s is valid from %s to %s", ErrExpired, name(c),
			c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// revoked checks each certificate in chain below the root against its
// issuer's CRLs.
func revoked(chain []*x509.Certificate, crls []*x509.RevocationList, now time.Time) error {
	for i := 0; i+1 < len(chain); i++ {
		cert, issuer := chain[i], chain[i+1]
		for _, crl := range crls {
			if crl == nil || !bytes.Equal(crl.RawIssuer, issuer.RawSubject) || crl.CheckSignatureFrom(issuer) != nil {
				continue
			}
			if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
				return fmt.Errorf("%w: %s's, current until %s", ErrStaleCRL, name(issuer), crl.NextUpdate.UTC().Format(time.RFC3339))
			}
			for _, e := range crl.RevokedCertificateEntries {
				if e.SerialNumber != nil && e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
					return fmt.Errorf("%w: %s (serial %x), by %s on %s", ErrRevoked, name(cert), cert.SerialNumber,
						name(issuer), e.RevocationTime.UTC().Format(time.RFC3339))
				}
			}
		}
	}
	return nil
}

// name is how a certificate is named in errors: its common name, or its
// subject.
func name(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return fmt.Sprintf("%q", c.Subject.CommonName)
	}
	return fmt.Sprintf("%q", c.Subject.String())
}

// AgreementKey is the X25519 key a certificate holds - WireGuard's. Go's
// x509.ParseCertificate does not read such a key (it leaves PublicKey nil),
// so it is read from the certificate's subject public key info. It is an
// error for any other kind of key, and for a certificate whose key usage
// leaves out key agreement.
func AgreementKey(c *x509.Certificate) (*ecdh.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(c.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdh.PublicKey)
	if !ok || pub.Curve() != ecdh.X25519() {
		return nil, fmt.Errorf("%s holds a %T, not an X25519 key", name(c), k)
	}
	if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageKeyAgreement == 0 {
		return nil, fmt.Errorf("%s's key usage leaves out key agreement", name(c))
	}
	return pub, nil
}
