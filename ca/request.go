package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
)

// NewRequest makes a certificate request (PEM) for name - and the names Also
// adds - signed by key, for a CA to Sign: the key stays where it was made.
// name is the subject's common name, and a DNS name, address or URI in the
// certificate too if it is one; a CA's name ("dmarts issuing CA") is only
// the common name. Subject sets the rest of the subject, and the common name
// too if it gives one.
func NewRequest(key crypto.Signer, name string, opts ...Option) ([]byte, error) {
	if _, err := AlgorithmOf(key.Public()); err != nil {
		return nil, err
	}
	if name == "" {
		return nil, errors.New("ca: a request needs a name")
	}
	s := options(opts)
	all := s.also
	if _, err := sortNames([]string{name}); err == nil {
		all = append([]string{name}, all...)
	}
	n, err := sortNames(all)
	if err != nil {
		return nil, err
	}
	subject := pkix.Name{}
	if s.subject != nil {
		subject = *s.subject
	}
	if subject.CommonName == "" && len(name) <= 64 {
		subject.CommonName = name
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            subject,
		DNSNames:           n.dns,
		IPAddresses:        n.ips,
		EmailAddresses:     n.emails,
		URIs:               n.uris,
		SignatureAlgorithm: signatureFor(key),
	}, key)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}
