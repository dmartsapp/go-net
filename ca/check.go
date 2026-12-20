package ca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"

	"github.com/dmartsapp/go-net/internal/pki"
)

// ErrStaleCRL is returned, wrapped, by CheckCert and Revocations for a
// revocation list past its next update: the issuer should have published a
// newer one, so this one cannot say the certificate is not revoked. Fetch the
// newer list; until then the certificate is refused. Match it with
// errors.Is. go-net/wg returns the same value.
var ErrStaleCRL = pki.ErrStaleCRL

// ErrIncompleteChain is returned, wrapped, by Authority.Check,
// Authority.CheckCert and CheckCert when the certificate cannot be followed
// up to the root: the topmost certificate given - often the certificate
// itself, with no chain - was issued by a CA whose certificate is not there.
// The message names both. Give the chain the certificate came with: a Cert's
// Chain, the intermediates a TLS peer sent, or Intermediates. A certificate
// whose chain ends in another root, one not trusted here, gets Go's
// x509.UnknownAuthorityError instead. Match it with errors.Is.
var ErrIncompleteChain = errors.New("the chain to the root is incomplete")

// incomplete is err, or ErrIncompleteChain naming the missing issuer when err
// is Go's unknown-authority error and the certificates given stop short of a
// root: the topmost one reached from c through inter is not self-issued.
func incomplete(err error, c *x509.Certificate, inter []*x509.Certificate) error {
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		return err
	}
	top := c
	for range len(inter) { // at most one step per certificate: no loops
		next := issuerOf(top, inter)
		if next == nil {
			break
		}
		top = next
	}
	if bytes.Equal(top.RawIssuer, top.RawSubject) {
		return err // a root of its own, not trusted here
	}
	return fmt.Errorf("%w: %s was issued by %s, whose certificate was not given - give the certificate's chain",
		ErrIncompleteChain, certName(top), issuerName(top))
}

// issuerOf is the certificate in list that issued c, or nil.
func issuerOf(c *x509.Certificate, list []*x509.Certificate) *x509.Certificate {
	for _, x := range list {
		if x != c && bytes.Equal(x.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(x) == nil {
			return x
		}
	}
	return nil
}

// certName and issuerName are how errors name a certificate and its issuer:
// the common name, or the whole subject.
func certName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return fmt.Sprintf("%q", c.Subject.CommonName)
	}
	return fmt.Sprintf("%q", c.Subject.String())
}

func issuerName(c *x509.Certificate) string {
	if c.Issuer.CommonName != "" {
		return fmt.Sprintf("%q", c.Issuer.CommonName)
	}
	return fmt.Sprintf("%q", c.Issuer.String())
}

// ParseCRL reads a certificate revocation list: PEM ("X509 CRL", what
// Authority.CRL makes and Save writes as crl.pem, skipping any other blocks)
// or DER. It does not check who signed it or whether it is current:
// CheckCert and Revocations do, against the issuer in the chain.
func ParseCRL(b []byte) (*x509.RevocationList, error) {
	l, err := pki.ParseCRL(b)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return l, nil
}

// CheckOption adds to what CheckCert checks against: the intermediates
// between the roots and the certificate, and the issuers' revocation lists.
type CheckOption func(*checkSettings)

type checkSettings struct {
	trust pki.Trust
}

// Intermediates are the CAs between a root and the certificate - what its
// holder sends with it (a Cert's Chain, without the root). They add up when
// given more than once.
func Intermediates(certs ...*x509.Certificate) CheckOption {
	return func(s *checkSettings) { s.trust.Intermediates = append(s.trust.Intermediates, certs...) }
}

// CRL gives the revocation lists the issuers publish (Authority.CRL makes
// them; ParseCRL reads one). A list is used for the issuer whose name it
// carries and whose key signed it; others are ignored. A certificate an
// issuer's list names is refused (ErrRevoked) - an intermediate too, and with
// it everything under it - and so is every certificate under an issuer whose
// list is past its next update (ErrStaleCRL). Without a list, an issuer is
// not checked for revocation. They add up when given more than once.
func CRL(lists ...*x509.RevocationList) CheckOption {
	return func(s *checkSettings) { s.trust.CRLs = append(s.trust.CRLs, lists...) }
}

// CheckCert checks a certificate as its receiver does, with no CA at hand:
// only the roots it trusts and the CRLs the issuers published. The
// certificate must chain to one of roots (through the Intermediates given),
// it and every CA above it must be valid now (ErrExpired), none of them may
// be on a list given with CRL (ErrRevoked), and those lists must be current
// (ErrStaleCRL). Without the intermediates it needs, it is refused with
// ErrIncompleteChain. Any key usage passes: what the certificate is for is the
// caller's to check.
//
// Authority.CheckCert is the same check made by the CA, with its own
// revocations; go-net/wg's CheckCert makes it for a WireGuard peer. For a
// TLS connection, Revocations makes it during the handshake.
func CheckCert(cert *x509.Certificate, roots *x509.CertPool, opts ...CheckOption) error {
	if cert == nil {
		return errors.New("ca: no certificate")
	}
	if roots == nil {
		return errors.New("ca: no roots to check the certificate against")
	}
	s := checkSettings{trust: pki.Trust{Roots: roots}}
	for _, o := range opts {
		if o != nil {
			o(&s)
		}
	}
	if _, err := pki.Check(cert, s.trust); err != nil {
		return fmt.Errorf("ca: %w", incomplete(err, cert, s.trust.Intermediates))
	}
	return nil
}

// Revocations are the CRLs one side of a TLS connection checks the other
// side's certificate against - Go's TLS checks the chain but never
// revocation. Its VerifyConnection goes into tls.Config.VerifyConnection,
// and Set swaps in newer lists while connections are being made: a CRL is
// current for days (CRLLife), so a long-running server fetches the issuers'
// new lists and sets them before the old ones end.
//
// The zero value is ready to use and refuses nothing until lists are set.
// It is safe for use by many goroutines; it must not be copied after first
// use.
type Revocations struct {
	mu    sync.RWMutex
	lists []*x509.RevocationList
}

// Set replaces the lists checked from the next handshake on: every issuer's
// list in one call (the root's for its intermediates, each intermediate's
// for its certificates). An issuer with no list here is not checked for
// revocation. Set with nothing clears them.
func (r *Revocations) Set(lists ...*x509.RevocationList) {
	keep := make([]*x509.RevocationList, 0, len(lists))
	for _, l := range lists {
		if l != nil {
			keep = append(keep, l)
		}
	}
	r.mu.Lock()
	r.lists = keep
	r.mu.Unlock()
}

// VerifyConnection is for tls.Config.VerifyConnection: it refuses a peer
// whose certificate, or a CA above it, is on one of the lists set
// (ErrRevoked), or is under an issuer whose list is out of date
// (ErrStaleCRL). Go calls it for every handshake, resumed sessions
// included, so a session made before a revocation cannot be resumed after
// it.
//
// A peer that shows no certificate passes: whether one is required is
// tls.Config.ClientAuth's to say. A certificate the handshake did not
// verify - InsecureSkipVerify, or a server with RequestClientCert or
// RequireAnyClientCert - is refused, as it has no chain to check.
func (r *Revocations) VerifyConnection(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	if len(cs.VerifiedChains) == 0 {
		return errors.New("ca: the peer's certificate was not verified, so its revocation cannot be checked")
	}
	r.mu.RLock()
	lists := r.lists
	r.mu.RUnlock()
	var first error
	for _, chain := range cs.VerifiedChains {
		roots := x509.NewCertPool()
		roots.AddCert(chain[len(chain)-1])
		inter := chain[1:max(1, len(chain)-1)]
		_, err := pki.Check(chain[0], pki.Trust{Roots: roots, Intermediates: inter, CRLs: lists})
		if err == nil {
			return nil // one clear chain is enough
		}
		if first == nil {
			first = err
		}
	}
	return fmt.Errorf("ca: %w", first)
}
