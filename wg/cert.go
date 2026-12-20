package wg

import (
	"crypto/ecdh"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/dmartsapp/go-net/internal/pki"
)

// The ways CheckCert refuses a certificate that is otherwise well formed;
// match them with errors.Is. go-net/ca returns the same values for the same
// reasons.
var (
	// ErrRevoked is a certificate on its issuer's revocation list.
	ErrRevoked = pki.ErrRevoked

	// ErrExpired is a certificate - or a CA above it - that has expired or is
	// not valid yet.
	ErrExpired = pki.ErrExpired

	// ErrStaleCRL is a revocation list past its next update: fetch the
	// issuer's newer one. Until then the certificate is refused, as a list
	// that old cannot say it is not revoked.
	ErrStaleCRL = pki.ErrStaleCRL
)

// ECDH is a public key as crypto/ecdh's X25519 key: what go-net/ca's
// Authority.IssueFor certifies. Call it on a public key ([Key.Public] gives
// one from a private key).
func (k Key) ECDH() *ecdh.PublicKey {
	p, err := ecdh.X25519().NewPublicKey(k[:])
	if err != nil {
		return nil // never: every 32 bytes are an X25519 public key
	}
	return p
}

// Certified is a peer as its certificate says, once [CheckCert] has checked
// it: what [SetPeerAsRoot] takes.
type Certified struct {
	Key     Key            // the peer's public key
	Name    string         // the certificate's common name: whom it is for
	Allowed []netip.Prefix // its IP addresses, each as a /32 or /128 (for Allow); none when it names none
	Expires time.Time      // when the certificate ends: take the peer out then, unless it is renewed
}

// CertOption adds to what CheckCert checks against: the intermediates
// between the roots and the certificate, and the issuers' revocation lists.
type CertOption func(*certCheck)

type certCheck struct {
	trust pki.Trust
}

// Intermediates are the CAs between a root and the certificate - what the
// peer sends with its certificate. They add up when given more than once.
func Intermediates(certs ...*x509.Certificate) CertOption {
	return func(c *certCheck) { c.trust.Intermediates = append(c.trust.Intermediates, certs...) }
}

// CRL gives the revocation lists the issuers publish (go-net/ca's
// Authority.CRL makes them; x509.ParseRevocationList reads one). A list is
// used for the issuer whose name it carries and whose key signed it, and
// others are ignored. A certificate an issuer's list names is refused
// (ErrRevoked), and so is every certificate under an issuer whose list is
// past its next update (ErrStaleCRL). Without a list, an issuer is not
// checked for revocation. They add up when given more than once.
func CRL(lists ...*x509.RevocationList) CertOption {
	return func(c *certCheck) { c.trust.CRLs = append(c.trust.CRLs, lists...) }
}

// CheckCert checks a peer's certificate against the roots this machine
// trusts, and says who the peer is: its WireGuard key, its name and its
// addresses, ready for SetPeerAsRoot. It needs no privileges and works on
// every system - it only checks.
//
// The certificate must chain to one of roots (through the Intermediates
// given), it and every CA above it must be valid now (ErrExpired), none may
// be on a revocation list given with CRL (ErrRevoked) and those lists must be
// current (ErrStaleCRL). Its key must be an X25519 key - WireGuard's - with
// a key usage that allows key agreement, as go-net/ca's Authority.IssueFor
// makes it.
//
// Run it again before Expires, and whenever a newer CRL is published: a peer
// already set stays set until it is taken out (RemovePeerAsRoot).
func CheckCert(cert *x509.Certificate, roots *x509.CertPool, opts ...CertOption) (Certified, error) {
	if cert == nil {
		return Certified{}, errors.New("wg: no certificate")
	}
	if roots == nil {
		return Certified{}, errors.New("wg: no roots to check the certificate against")
	}
	c := certCheck{trust: pki.Trust{Roots: roots}}
	for _, o := range opts {
		if o != nil {
			o(&c)
		}
	}
	if _, err := pki.Check(cert, c.trust); err != nil {
		return Certified{}, fmt.Errorf("wg: %w", err)
	}
	pub, err := pki.AgreementKey(cert)
	if err != nil {
		return Certified{}, fmt.Errorf("wg: %w", err)
	}
	out := Certified{Name: cert.Subject.CommonName, Expires: cert.NotAfter}
	copy(out.Key[:], pub.Bytes())
	for _, ip := range cert.IPAddresses {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		a = a.Unmap()
		out.Allowed = append(out.Allowed, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
