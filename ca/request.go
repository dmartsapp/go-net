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

// NewRequest makes a certificate request (PEM, "CERTIFICATE REQUEST") for
// name - and the names Also adds - signed by key, for a CA to Sign: the key
// stays on the machine that made it, and only the request travels. openssl
// and other CAs sign it too.
//
// name is the subject's common name (if it is 64 characters or fewer), and a
// DNS name, address, email address or URI in the request too if it is one; a
// CA's name ("dmarts issuing CA") or a Kubernetes user ("system:node:worker1")
// is the common name only. Subject sets the rest of the subject, and the
// common name too if it gives one. Also and Subject apply; other options are
// ignored - what the certificate is for, and how long, is the CA's to decide.
//
// It is an error when name is empty, when a name Also adds is malformed, and
// when key is one this package does not accept (ErrWeakKey).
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
