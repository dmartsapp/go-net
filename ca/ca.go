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
// # The usual shape
//
// A root CA, kept offline (Save it, and Load it only to make or renew an
// intermediate); one intermediate under it per purpose or site, which signs
// the end certificates; and end certificates for servers and clients, renewed
// before CertLife runs out. A client trusts the root only (Authority.Pool,
// Cert.ClientTLS), so intermediates and end certificates can be replaced
// without touching the clients.
//
// # Keys
//
// ECDSA P-256, P-384 and P-521; Ed25519; ML-DSA-65 and ML-DSA-87
// (post-quantum, FIPS 204); RSA-4096 for clients that know nothing newer -
// see [Algorithm]. Nothing weaker is made, signed for or accepted: no RSA
// under 3072 bits, no SHA-1, no other curves ([ErrWeakKey]). A CA's algorithm
// and its certificates' are independent.
//
// X25519, WireGuard's key, cannot sign: it is never made here and never a
// CA's, but [Authority.IssueFor] certifies one made elsewhere, for go-net/wg's
// CheckCert to check.
//
// # Names
//
// A certificate's names are told apart by their form: an IP address
// ("10.0.0.5", "2001:db8::5"); a URI, with "://" ("spiffe://dmarts.app/api");
// an email address, with "@" ("ops@dmarts.app"); anything else is a DNS name
// ("api.dmarts.app", "*.dmarts.app"), lower-cased, its trailing dot dropped,
// "*" allowed only as the whole first label of three or more. Names are
// trimmed of spaces and duplicates are dropped. A malformed name is an error,
// never passed along. The first name is also the certificate's common name
// (unless [Subject] gives one), if it is 64 characters or fewer - X.509's
// limit; a longer one is a name only.
//
// # Validity
//
// Each certificate starts an hour before it is made, so a machine whose clock
// is a little behind still accepts it, and lasts [RootLife],
// [IntermediateLife] or [CertLife] from the moment it is made unless [Valid]
// says otherwise - but never beyond its issuer's end: a certificate made a
// year before its intermediate expires lasts at most that year.
//
// # Checks
//
// Every certificate this package signs is verified before it is returned, as
// a TLS stack would: the chain to the root, the key usages, the path lengths
// ([MaxPathLen]) and the name constraints ([Permit]). One that would not be
// valid is refused with an error, rather than handed out to fail later.
//
// # Errors and concurrency
//
// Errors start with "ca: ". [ErrRevoked] and [ErrWeakKey] can be matched with
// errors.Is. An [Authority] may be used by several goroutines at once:
// issuing, signing, revoking and making CRLs are safe together. Changing its
// exported fields while it is in use is not.
//
// It needs no privileges.
package ca

import (
	"crypto/x509/pkix"
	"fmt"
	"time"

	"github.com/dmartsapp/go-net/internal/pki"
)

// Algorithm is a kind of key, and with it how certificates are signed: the
// algorithm of the key that signs decides the signature. Its zero value means
// "the default" wherever an Algorithm is taken ([Key]).
type Algorithm int

// The keys it makes and accepts. P384 is the default for CAs, P256 for end
// certificates and [NewKey].
//
//	Algorithm  Key, signature                TLS                 Who takes it
//	P256       ECDSA P-256, SHA-256          1.2 and 1.3         every TLS stack and browser
//	P384       ECDSA P-384, SHA-384          1.2 and 1.3         every TLS stack and browser
//	P521       ECDSA P-521, SHA-512          1.2 and 1.3         TLS stacks; not browsers
//	Ed25519    Ed25519 (EdDSA)               1.2 and 1.3         Go, OpenSSL 1.1.1+; not browsers
//	MLDSA65    ML-DSA-65 (FIPS 204)          1.3 only            Go 1.27+, OpenSSL 3.5+
//	MLDSA87    ML-DSA-87 (FIPS 204)          1.3 only            as MLDSA65
//	RSA4096    RSA 4096 bits, SHA-384        1.2 and 1.3         everything, including old clients
//	X25519     X25519 (key agreement only)   -                   WireGuard; certified with IssueFor
//
// ML-DSA is post-quantum: a quantum computer that breaks ECDSA, Ed25519 and
// RSA does not break it. ML-DSA-65 is NIST's category 3 (about AES-192),
// ML-DSA-87 category 5 (about AES-256); ML-DSA-44 is not made or accepted.
// Keys and signatures are larger, and so is every TLS handshake: a P-256
// end certificate is about 450 bytes (DER), RSA-4096 about 1.4 KB, ML-DSA-65
// about 5.6 KB and ML-DSA-87 about 7.5 KB.
//
// X25519 is WireGuard's key. It cannot sign, so it is never a CA's key, never
// made here and never in a TLS certificate: an X25519 key made elsewhere is
// certified with [Authority.IssueFor].
const (
	P256    Algorithm = iota + 1 // ECDSA P-256, signing with SHA-256: every TLS stack and browser
	P384                         // ECDSA P-384, signing with SHA-384: every TLS stack and browser
	P521                         // ECDSA P-521, signing with SHA-512: the strongest curve (browsers do not take it in TLS)
	Ed25519                      // Ed25519: fast and small; for internal use (browsers do not take it)
	MLDSA65                      // ML-DSA-65, post-quantum (FIPS 204): TLS 1.3 only; Go 1.27+, OpenSSL 3.5+
	MLDSA87                      // ML-DSA-87, post-quantum, the strongest parameter set: as MLDSA65
	RSA4096                      // RSA 4096 bits, signing with SHA-384 (PKCS #1 v1.5): for legacy clients only
	X25519                       // X25519, WireGuard's key: key agreement only, certified with IssueFor
)

// String names the algorithm as openssl and most tools do: "ECDSA P-256",
// "ECDSA P-384", "ECDSA P-521", "Ed25519", "ML-DSA-65", "ML-DSA-87",
// "RSA-4096", "X25519"; "unknown algorithm" for any other value.
// [ParseAlgorithm] reads each of these back.
func (a Algorithm) String() string { return pki.Algorithm(a).String() }

// ParseAlgorithm reads an algorithm's name as a config file or a flag might
// give it, in any case and with or without spaces, hyphens, underscores or
// the word "ECDSA": "P256", "p-256" and "ECDSA P-256" are all [P256];
// "Ed25519"; "MLDSA65" or "ML-DSA-65"; "RSA4096" or "RSA-4096"; "X25519";
// and so on. Any other name is an error that lists the names it takes.
func ParseAlgorithm(name string) (Algorithm, error) {
	a, err := pki.ParseAlgorithm(name)
	if err != nil {
		return 0, fmt.Errorf("ca: %w", err)
	}
	return Algorithm(a), nil
}

// Default lifetimes, used when [Valid] is not given. Years are counted as 365
// days, so a lifetime of years ends a day or two before the same calendar
// date (the leap days in between). A certificate also starts an hour before
// it is made, and never outlasts its issuer: see the package's Validity.
const (
	// RootLife is a root CA's: 10 years - 3650 days, 87600 hours (NewRoot).
	// A root is long-lived because every client trusts it by name: replacing
	// it means updating every one of them.
	RootLife = 10 * 365 * 24 * time.Hour

	// IntermediateLife is an intermediate CA's: 5 years - 1825 days, 43800
	// hours (NewIntermediate, and Sign with AsCA).
	IntermediateLife = 5 * 365 * 24 * time.Hour

	// CertLife is an end certificate's: 90 days - 2160 hours (Issue, Sign).
	// Short, as public CAs now make them: a stolen key is good for weeks, not
	// years. Renew at two-thirds (60 days) to leave room for a failed renewal.
	CertLife = 90 * 24 * time.Hour

	// CRLLife is how long a revocation list is current: 7 days - 168 hours
	// (Authority.CRL). Clients that check revocation treat a CRL past it as
	// missing, so make and publish a new one well before: daily is common.
	CRLLife = 7 * 24 * time.Hour
)

// Option changes what is made. Every one is optional, and an option a
// function has no use for is ignored - Key on Sign, Permit on Issue, and so
// on: each option says where it applies. When the same option is given twice,
// the last one counts, except Also and Permit, which add up. A nil Option is
// skipped.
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

// Key chooses the algorithm of the key that is made: by default P384 for a CA
// (NewRoot, NewIntermediate), P256 for an end certificate (Issue) and for
// NewKey. Sign, IssueFor and NewRequest make no key - the request's or the
// given key is used - so they ignore it. An algorithm this package does not
// make is an error from the function given it, X25519 included: it cannot
// sign, so an X25519 key is made elsewhere and certified with IssueFor.
func Key(a Algorithm) Option { return func(s *settings) { s.alg = a } }

// Valid sets how long a certificate or a CRL is valid, from the moment it is
// made: by default RootLife (NewRoot), IntermediateLife (NewIntermediate,
// Sign with AsCA), CertLife (Issue, Sign) or CRLLife (CRL). Zero or less
// means the default. A certificate never outlives its issuer: one asked to
// last longer ends with its issuer, without an error.
//
//	ca.Valid(30 * 24 * time.Hour)     // 30 days
//	ca.Valid(2 * 365 * 24 * time.Hour) // 2 years of 365 days
func Valid(d time.Duration) Option { return func(s *settings) { s.life = d } }

// Also adds names to a certificate besides the first: DNS names, IP
// addresses, email addresses and URIs, told apart by their form (see the
// package's Names). It applies to Issue, Sign (the request's names come
// first) and NewRequest, and adds up when given more than once. A malformed
// name makes the call fail.
//
//	ca.Also("api.internal", "10.0.0.5", "2001:db8::5", "spiffe://dmarts.app/api")
func Also(names ...string) Option { return func(s *settings) { s.also = append(s.also, names...) } }

var (
	// ServerOnly makes an end certificate for TLS servers only: its extended
	// key usage is serverAuth, and a server that checks client certificates
	// (Go and most stacks do) refuses it from a client. By default an end
	// certificate serves both servers and clients. It applies to Issue and
	// Sign.
	ServerOnly Option = func(s *settings) { s.server, s.client = true, false }

	// ClientOnly makes an end certificate for TLS clients only: its extended
	// key usage is clientAuth, so no server can use it. Its name may then be
	// an identity rather than a host name - a Kubernetes user - and it needs
	// no other name (see Authority.Issue). It applies to Issue and Sign.
	ClientOnly Option = func(s *settings) { s.server, s.client = false, true }

	// AsCA has Sign make an intermediate CA from a request, rather than an
	// end certificate: for an intermediate whose key stays on another machine
	// (an HSM, or a site's own server). Valid, MaxPathLen, Permit and Subject
	// apply to it, as with NewIntermediate.
	AsCA Option = func(s *settings) { s.asCA = true }
)

// Permit limits the names a CA may sign for, to these and what is under them.
// It applies to NewRoot, NewIntermediate and Sign with AsCA, and adds up when
// given more than once. Each entry is one of:
//
//	"dmarts.app"   a domain: dmarts.app itself and every name under it
//	"10.0.0.0/8"   a network: the IPv4 or IPv6 addresses in it
//	"@dmarts.app"  a mail domain: email addresses at dmarts.app
//
// Each kind is limited only when at least one entry of that kind is given:
// Permit("dmarts.app") limits DNS names, but leaves IP addresses and email
// addresses unlimited. To limit them too, name them: Permit("dmarts.app",
// "10.0.0.0/8", "@dmarts.app"). URIs are not limited.
//
// It is written into the CA's certificate as critical name constraints, so
// every TLS stack enforces it too, not only this package. A certificate's
// names must be within the limits of every CA above it, so an intermediate
// can narrow its issuer's limits but not widen them: a wider Permit on an
// intermediate is accepted, and has no effect beyond its issuer's. A
// certificate outside the limits is refused when it is made. A malformed
// entry makes the call fail.
func Permit(names ...string) Option {
	return func(s *settings) { s.permit = append(s.permit, names...) }
}

// MaxPathLen sets how many more CAs may follow a CA in a chain - its path
// length. By default a root allows 1 (root, intermediate, end certificate)
// and an intermediate 0 (it signs end certificates only). A CA's path length
// must be less than its issuer's: a root with MaxPathLen(2) can have an
// intermediate with MaxPathLen(1), which can have one more under it. -1
// means no limit, which only a CA without a limit above it may have. It
// applies to NewRoot, NewIntermediate and Sign with AsCA; one beyond what
// the issuer allows is an error.
func MaxPathLen(n int) Option { return func(s *settings) { s.maxPath, s.hasMaxPath = n, true } }

// Subject sets the certificate's subject - organisation, unit, country,
// locality, ... - which identifies whom it is for, beyond its names. Its
// common name, if it has one, is the certificate's; otherwise the common name
// is the first name given (the name passed to the function). It applies to
// every function that makes a certificate or a request; Sign uses the
// request's subject when it is not given.
//
// For Kubernetes client certificates, the common name is the user and the
// organisations are the user's groups:
//
//	ca.Subject(pkix.Name{CommonName: "farhan", Organization: []string{"system:masters"}})
//
// TLS clients match a server's names, never its subject: the subject is for
// people, logs and authorisation, not for finding the server.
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
