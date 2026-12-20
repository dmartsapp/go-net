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

// CheckOption adds to what CheckCert and Authority.CheckCert check: the
// intermediates between the roots and the certificate, the issuers'
// revocation lists, and what the certificate must be for - its uses and the
// hosts it names.
type CheckOption func(*checkSettings)

type checkSettings struct {
	trust pki.Trust
	uses  []x509.ExtKeyUsage
	hosts []string
}

// Usage requires the certificate to be usable for each use given - TLS
// server or client authentication, code signing, ... - by its extended key
// usages and those of every CA above it, as Go's TLS decides it: a CA that
// lists uses limits what is under it, and a certificate that lists none may
// be used for anything. go-net/ca's ServerOnly and ClientOnly certificates
// list one use; others list both. Without Usage any use passes.
//
// A certificate that is not for a use is refused with an error that wraps
// Go's x509.CertificateInvalidError, its Reason x509.IncompatibleUsage:
// match it with errors.As. Uses add up when given more than once.
func Usage(uses ...x509.ExtKeyUsage) CheckOption {
	return func(s *checkSettings) { s.uses = append(s.uses, uses...) }
}

// Host requires the certificate to be for that host: a DNS name (matched by
// its DNS names, wildcards included) or an IP address (by its IP addresses),
// as a TLS client checks the server it dialled. The common name is not
// looked at, as Go's TLS has not since Go 1.15: Host is for hosts, not for
// checking who a client certificate names (its Subject).
//
// A certificate for another host is refused with an error that wraps Go's
// x509.HostnameError: match it with errors.As. Given more than once, the
// certificate must be for every host given.
func Host(name string) CheckOption {
	return func(s *checkSettings) { s.hosts = append(s.hosts, name) }
}

// usesAndHosts checks c - already checked to chain to roots through inter -
// for every use and host in s, stopping at the first it is not for.
func (s checkSettings) usesAndHosts(c *x509.Certificate, roots *x509.CertPool, inter []*x509.Certificate) error {
	if len(s.uses) > 0 {
		pool := x509.NewCertPool()
		for _, x := range inter {
			pool.AddCert(x)
		}
		for _, u := range s.uses {
			// Go's own rule, along the chain: the chain is built again with
			// this use required.
			_, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{u}})
			if err != nil {
				return fmt.Errorf("ca: %s is not for %s: %w", certName(c), useName(u), err)
			}
		}
	}
	for _, h := range s.hosts {
		if h == "" {
			return errors.New("ca: Host was given an empty name")
		}
		if err := c.VerifyHostname(h); err != nil {
			return fmt.Errorf("ca: %s is not for host %q: %w", certName(c), h, err)
		}
	}
	return nil
}

// useName is how errors name an extended key usage.
func useName(u x509.ExtKeyUsage) string {
	switch u {
	case x509.ExtKeyUsageAny:
		return "any use"
	case x509.ExtKeyUsageServerAuth:
		return "TLS server authentication"
	case x509.ExtKeyUsageClientAuth:
		return "TLS client authentication"
	case x509.ExtKeyUsageCodeSigning:
		return "code signing"
	case x509.ExtKeyUsageEmailProtection:
		return "email protection"
	case x509.ExtKeyUsageTimeStamping:
		return "time stamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "OCSP signing"
	}
	return fmt.Sprintf("extended key usage %d", u)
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
// ErrIncompleteChain. Usage and Host check what it is for: without them,
// any use and any name pass. It stops at the first problem, in this order:
// the chain, the dates, the revocations, the uses, the hosts.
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
	return s.usesAndHosts(cert, roots, s.trust.Intermediates)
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
