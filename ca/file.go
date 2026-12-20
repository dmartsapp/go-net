package ca

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
)

// The files Load and Authority.Save use when no Names or CRLFile is given.
const (
	certFile = "ca.crt"
	keyFile  = "ca.key"
	crlFile  = "crl.pem"
)

// The files LoadCert and Cert.Save use when no Names is given.
const (
	leafCertFile = "cert.crt"
	leafKeyFile  = "cert.key"
)

// FileOption changes the files Load, LoadCert and the two Save methods
// use: Names for the certificate and the key, CRLFile for a CA's
// revocation list. A nil FileOption is skipped.
type FileOption func(*files)

// files is where a CA or a certificate is read from or written to.
type files struct {
	cert, key, crl  string
	named, crlNamed bool
	err             error
}

func (f *files) fail(err error) {
	if f.err == nil {
		f.err = err
	}
}

// Names names the certificate's file and the key's, in place of ca.crt and
// ca.key for a CA and cert.crt and cert.key for an end certificate. A
// relative name is in the directory Load or Save was given, and may be in
// a folder under it ("private/cakey.pem"); an absolute one is used as it
// is, whatever the directory. The certificate's name must not be empty. An
// empty key name means no key file: LoadCert reads the certificate only,
// and Cert.Save writes only a certificate that has no key here; a CA
// always needs its key. Giving Names twice is an error.
func Names(cert, key string) FileOption {
	return func(f *files) {
		switch {
		case f.named:
			f.fail(errors.New("ca: Names given twice"))
		case cert == "":
			f.fail(errors.New("ca: Names needs the certificate's file"))
		default:
			f.named, f.cert, f.key = true, cert, key
		}
	}
}

// CRLFile names a CA's revocation list, in place of crl.pem: for two CAs
// in one directory, or a layout of another tool's. Load reads the
// revocations from it, when it is there, and Authority.Save writes it; a
// name is relative or absolute as in Names. Only a CA has a CRL, so
// LoadCert and Cert.Save refuse it. An empty name, or giving it twice, is
// an error.
func CRLFile(name string) FileOption {
	return func(f *files) {
		switch {
		case f.crlNamed:
			f.fail(errors.New("ca: CRLFile given twice"))
		case name == "":
			f.fail(errors.New("ca: CRLFile needs a name"))
		default:
			f.crlNamed, f.crl = true, name
		}
	}
}

// fileNames is where the files are: the defaults given, changed by opts,
// each in dir unless absolute.
func fileNames(dir, cert, key string, opts []FileOption) (files, error) {
	f := files{cert: cert, key: key, crl: crlFile}
	for _, o := range opts {
		if o != nil {
			o(&f)
		}
	}
	if f.err != nil {
		return f, f.err
	}
	f.cert, f.key, f.crl = in(dir, f.cert), in(dir, f.key), in(dir, f.crl)
	return f, nil
}

func in(dir, name string) string {
	if name == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(dir, name)
}

// mayWrite checks, before anything is written, that saving cert (and key,
// when not nil) to these files replaces nothing of another's: a
// certificate file there must hold a certificate for the same names - the
// same one saved again, or a renewal - and a key file with no certificate
// beside it must hold the same key.
func mayWrite(certPath, keyPath string, cert *x509.Certificate, key crypto.Signer) error {
	b, err := os.ReadFile(certPath) //nolint:gosec // G304: the file the caller names
	switch {
	case err == nil:
		certs, err := ParseCerts(b)
		if err != nil {
			return fmt.Errorf("ca: %s holds no certificate, so it is not replaced", certPath)
		}
		if !sameNames(certs[0], cert) {
			return fmt.Errorf("ca: %s holds the certificate of %s, so it is not replaced: give Names", certPath, certName(certs[0]))
		}
		return nil
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("ca: %w", err)
	}
	if key == nil {
		return nil
	}
	b, err = os.ReadFile(keyPath) //nolint:gosec // G304: the file the caller names
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("ca: %w", err)
	}
	old, err := ParseKey(b)
	if err != nil || !samePublic(old.Public(), key.Public()) {
		return fmt.Errorf("ca: %s holds another key, with no certificate beside it, so it is not replaced: give Names", keyPath)
	}
	return nil
}

// mayWriteCRL checks that the file at path, if there is one, is this CA's
// revocation list.
func mayWriteCRL(path string, ca *x509.Certificate) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the file the caller names
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("ca: %w", err)
	}
	_, err = readCRL(path, b, ca)
	return err
}

// readCRL parses b, the file at path, and checks that ca signed it.
func readCRL(path string, b []byte, ca *x509.Certificate) (*x509.RevocationList, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("ca: %s holds no CRL", path)
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: %s: %w", path, err)
	}
	if err := crl.CheckSignatureFrom(ca); err != nil {
		by := crl.Issuer.CommonName
		if by == "" {
			by = crl.Issuer.String()
		}
		return nil, fmt.Errorf("ca: %s is the CRL of %q, not of this CA, so give CRLFile: %w", path, by, err)
	}
	return crl, nil
}

// sameNames says whether two certificates are for the same subject and
// the same names: one saved again, or its renewal.
func sameNames(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubject, b.RawSubject) &&
		sameSet(a.DNSNames, b.DNSNames) &&
		sameSet(a.EmailAddresses, b.EmailAddresses) &&
		sameSet(strs(a.IPAddresses, net.IP.String), strs(b.IPAddresses, net.IP.String)) &&
		sameSet(strs(a.URIs, (*url.URL).String), strs(b.URIs, (*url.URL).String))
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

func strs[T any](xs []T, s func(T) string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = s(x)
	}
	return out
}

func samePublic(a, b crypto.PublicKey) bool {
	pub, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(b)
}

// makeDirs makes the folders of the files about to be written, readable by
// their owner only.
func makeDirs(paths ...string) error {
	for _, p := range paths {
		if p == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return fmt.Errorf("ca: %w", err)
		}
	}
	return nil
}

// writeFile writes b to path with mode - set before anything is written, so
// a key saved over an older, wider-open file is never readable by others.
func writeFile(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode) //nolint:gosec // G304: the file the caller names
	if err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("ca: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("ca: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	return nil
}
