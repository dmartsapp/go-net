// Package ca is a small certificate authority: it makes a root CA,
// intermediates under it, keys and end certificates, signs requests made
// elsewhere after checking them, revokes, and publishes revocation lists.
// Everything it writes is plain PEM - PKCS#8 keys, X.509 certificates, CRLs -
// that openssl and every TLS stack read.
//
// A name is all a certificate needs; the rest has defaults:
//
//	root, err := ca.NewRoot("dmarts root CA")                  // ECDSA P-384, 10 years
//	inter, err := root.NewIntermediate("dmarts issuing CA")    // ECDSA P-384, 5 years
//	cert, err := inter.Issue("api.dmarts.app", ca.Also("10.0.0.5")) // ECDSA P-256, 90 days
//	srv := &http.Server{TLSConfig: cert.ServerTLS()}
//
// Keys: ECDSA P-256, P-384 and P-521; Ed25519; ML-DSA-65 and ML-DSA-87
// (post-quantum, FIPS 204); RSA-4096 for clients that know nothing newer.
// Nothing weaker is made, signed for or accepted: no RSA under 3072 bits, no
// SHA-1, no other curves.
//
// It needs no privileges.
package ca

import (
	"crypto/x509/pkix"
	"fmt"
	"strings"
	"time"
)

// Algorithm is a kind of key.
type Algorithm int

// The keys it makes. P384 is the default for CAs, P256 for end certificates.
const (
	P256    Algorithm = iota + 1 // ECDSA P-256, signing with SHA-256: every TLS stack and browser
	P384                         // ECDSA P-384, SHA-384
	P521                         // ECDSA P-521, SHA-512: the strongest curve (browsers do not take it in TLS)
	Ed25519                      // Ed25519: fast and small; internal use (browsers do not take it)
	MLDSA65                      // ML-DSA-65, post-quantum (FIPS 204); TLS 1.3, OpenSSL 3.5 and later
	MLDSA87                      // ML-DSA-87, post-quantum, the strongest set; as MLDSA65
	RSA4096                      // RSA 4096 bits, signing with SHA-384: for legacy clients only
)

var algorithmNames = map[Algorithm]string{
	P256: "ECDSA P-256", P384: "ECDSA P-384", P521: "ECDSA P-521", Ed25519: "Ed25519",
	MLDSA65: "ML-DSA-65", MLDSA87: "ML-DSA-87", RSA4096: "RSA-4096",
}

// String names the algorithm: "ECDSA P-256", "ML-DSA-65", ...
func (a Algorithm) String() string {
	if n, ok := algorithmNames[a]; ok {
		return n
	}
	return "unknown algorithm"
}

// ParseAlgorithm reads an algorithm's name as a config file or a flag might
// give it, in any case: "P256", "P-256" or "ECDSA P-256"; "Ed25519";
// "MLDSA65" or "ML-DSA-65"; "RSA4096" or "RSA-4096"; and so on.
func ParseAlgorithm(name string) (Algorithm, error) {
	norm := strings.NewReplacer("ecdsa", "", " ", "", "-", "", "_", "")
	for a, s := range algorithmNames {
		if norm.Replace(strings.ToLower(name)) == norm.Replace(strings.ToLower(s)) {
			return a, nil
		}
	}
	return 0, fmt.Errorf("ca: no algorithm %q: P256, P384, P521, Ed25519, MLDSA65, MLDSA87 or RSA4096", name)
}

// Default lifetimes.
const (
	RootLife         = 10 * 365 * 24 * time.Hour
	IntermediateLife = 5 * 365 * 24 * time.Hour
	CertLife         = 90 * 24 * time.Hour
	CRLLife          = 7 * 24 * time.Hour
)

// Option changes what is made. Every one is optional.
type Option func(*settings)

type settings struct {
	alg        Algorithm
	life       time.Duration
	also       []string
	server     bool
	client     bool
	permit     []string
	maxPath    int
	hasMaxPath bool
	subject    *pkix.Name
	asCA       bool
}

// Key chooses the key's algorithm: by default P384 for a CA, P256 for the
// rest.
func Key(a Algorithm) Option { return func(s *settings) { s.alg = a } }

// Valid sets how long a certificate (or a CRL) is valid: by default RootLife,
// IntermediateLife, CertLife or CRLLife. A certificate never outlives its
// issuer: it ends with it at the latest.
func Valid(d time.Duration) Option { return func(s *settings) { s.life = d } }

// Also adds names to a certificate besides the first: DNS names, IP
// addresses, email addresses and URIs, told apart by their form.
func Also(names ...string) Option { return func(s *settings) { s.also = append(s.also, names...) } }

var (
	// ServerOnly makes a certificate for TLS servers only. By default an end
	// certificate serves both servers and clients.
	ServerOnly Option = func(s *settings) { s.server, s.client = true, false }
	// ClientOnly makes a certificate for TLS clients only.
	ClientOnly Option = func(s *settings) { s.server, s.client = false, true }
	// AsCA has Sign make an intermediate CA from a request, rather than an
	// end certificate.
	AsCA Option = func(s *settings) { s.asCA = true }
)

// Permit limits the names a CA may sign for, to these and what is under them:
// "dmarts.app" (the domain and its subdomains), "10.0.0.0/8" (addresses in
// it), "@dmarts.app" (email addresses there). It is written into the CA's
// certificate as name constraints, so every TLS stack enforces it too, and an
// intermediate can only narrow its issuer's.
func Permit(names ...string) Option {
	return func(s *settings) { s.permit = append(s.permit, names...) }
}

// MaxPathLen sets how many intermediates may follow a CA: by default 1 under
// a root (root, intermediate, end certificate) and 0 under an intermediate
// (it signs end certificates only).
func MaxPathLen(n int) Option { return func(s *settings) { s.maxPath, s.hasMaxPath = n, true } }

// Subject sets the certificate's subject - organisation, unit, country, ...
// Its common name, if it has one, is the certificate's; otherwise the common
// name is the first name given. For Kubernetes, the common name is the user
// and the organisations are the user's groups.
func Subject(name pkix.Name) Option { return func(s *settings) { s.subject = &name } }

func options(opts []Option) settings {
	s := settings{server: true, client: true}
	for _, o := range opts {
		if o != nil {
			o(&s)
		}
	}
	return s
}
