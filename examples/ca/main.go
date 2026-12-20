// Command ca shows the ca module: a root CA, an intermediate under it, end
// certificates, requests signed from elsewhere, revocation. Every file it
// writes is plain PEM that openssl reads.
//
//	go run ./ca root -dir pki/root                                  # ECDSA P-384, 10 years
//	go run ./ca intermediate -ca pki/root -dir pki/issuing          # ECDSA P-384, 5 years
//	go run ./ca issue -ca pki/issuing -out pki/certs api.test 10.0.0.5   # ECDSA P-256, 90 days
//	go run ./ca request -out pki/req web.test                       # a key and a request, made "elsewhere"
//	go run ./ca sign -ca pki/issuing -out pki/certs pki/req/web.test.csr
//	go run ./ca revoke -ca pki/issuing pki/certs/api.test.crt       # writes pki/issuing/crl.pem
//	go run ./ca check -ca pki/issuing pki/certs/api.test.crt
//	go run ./ca crl -ca pki/issuing                                 # a fresh CRL, to publish (also crl.pem)
//	go run ./ca show pki/certs/web.test.crt                         # certificates, requests, CRLs, keys
//	go run ./ca demo                                                # all of it in memory, and a mutual TLS call
//
// Flags come before names. -key picks the algorithm (P256, P384, P521,
// Ed25519, MLDSA65, MLDSA87, RSA4096), -valid the lifetime, -permit the names
// a CA may sign for, -server or -client what an end certificate is for.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dmartsapp/go-net/ca"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "root":
		err = root(args)
	case "intermediate":
		err = intermediate(args)
	case "issue":
		err = issue(args)
	case "request":
		err = request(args)
	case "sign":
		err = sign(args)
	case "revoke":
		err = revoke(args)
	case "check":
		err = check(args)
	case "crl":
		err = crl(args)
	case "show":
		err = show(args)
	case "demo":
		err = demo()
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ca:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: ca root|intermediate|issue|request|sign|revoke|check|crl|show|demo [flags] [names or files]
  root         -dir DIR [-name N] [-key A] [-valid D] [-permit P,...]
  intermediate -ca DIR -dir DIR [-name N] [-key A] [-valid D] [-permit P,...]
  issue        -ca DIR -out DIR [-key A] [-valid D] [-server|-client] NAME [MORE NAMES]
  request      -out DIR [-key A] NAME [MORE NAMES]
  sign         -ca DIR -out DIR [-valid D] [-server|-client|-as-ca] FILE.csr
  revoke       -ca DIR FILE.crt
  check        -ca DIR FILE.crt
  crl          -ca DIR [-valid D]
  show         FILE...
  demo`)
	os.Exit(2)
}

// common holds the flags the commands share; each declares the ones it takes.
type common struct {
	fs                 *flag.FlagSet
	ca, dir, out, name *string
	key, permit        *string
	valid              *time.Duration
	server, client     *bool
	asCA               *bool
}

func flags(cmd string) *common {
	return &common{fs: flag.NewFlagSet(cmd, flag.ExitOnError)}
}

func (c *common) withCA() *common {
	c.ca = c.fs.String("ca", "", "the CA's directory (ca.crt, ca.key)")
	return c
}
func (c *common) withDir(what string) *common { c.dir = c.fs.String("dir", "", what); return c }
func (c *common) withOut() *common {
	c.out = c.fs.String("out", ".", "where to write NAME.crt and NAME.key")
	return c
}
func (c *common) withName(def string) *common {
	c.name = c.fs.String("name", def, "its name")
	return c
}
func (c *common) withKey() *common {
	c.key = c.fs.String("key", "", "the key's algorithm (default P384 for a CA, P256 otherwise)")
	return c
}
func (c *common) withValid() *common {
	c.valid = c.fs.Duration("valid", 0, "how long it is valid (default: the module's)")
	return c
}
func (c *common) withPermit() *common {
	c.permit = c.fs.String("permit", "", "names it may sign for: dmarts.app,10.0.0.0/8,@dmarts.app")
	return c
}
func (c *common) withUse() *common {
	c.server = c.fs.Bool("server", false, "for TLS servers only")
	c.client = c.fs.Bool("client", false, "for TLS clients only")
	return c
}

// parse reads the flags, then turns them into options.
func (c *common) parse(args []string) []ca.Option {
	_ = c.fs.Parse(args)
	var opts []ca.Option
	if c.key != nil && *c.key != "" {
		a, err := ca.ParseAlgorithm(*c.key)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		opts = append(opts, ca.Key(a))
	}
	if c.valid != nil && *c.valid > 0 {
		opts = append(opts, ca.Valid(*c.valid))
	}
	if c.permit != nil && *c.permit != "" {
		opts = append(opts, ca.Permit(strings.Split(*c.permit, ",")...))
	}
	if c.server != nil && *c.server {
		opts = append(opts, ca.ServerOnly)
	}
	if c.client != nil && *c.client {
		opts = append(opts, ca.ClientOnly)
	}
	if c.asCA != nil && *c.asCA {
		opts = append(opts, ca.AsCA)
	}
	return opts
}

// need fails unless every flag given has a value.
func need(flags ...*string) error {
	for _, f := range flags {
		if f == nil || *f == "" {
			return errors.New("missing a flag: see ca -h")
		}
	}
	return nil
}

func root(args []string) error {
	c := flags("root").withDir("where to write ca.crt and ca.key").withName("root CA").withKey().withValid().withPermit()
	opts := c.parse(args)
	if err := need(c.dir); err != nil {
		return err
	}
	a, err := ca.NewRoot(*c.name, opts...)
	if err != nil {
		return err
	}
	if err := a.Save(*c.dir); err != nil {
		return err
	}
	fmt.Printf("%s: %s, %s, until %s\n", *c.dir, a.Cert.Subject.CommonName, alg(a.Cert), day(a.Cert.NotAfter))
	return nil
}

func intermediate(args []string) error {
	c := flags("intermediate").withCA().withDir("where to write its ca.crt and ca.key").withName("issuing CA").withKey().withValid().withPermit()
	opts := c.parse(args)
	if err := need(c.ca, c.dir); err != nil {
		return err
	}
	parent, err := ca.Load(*c.ca)
	if err != nil {
		return err
	}
	a, err := parent.NewIntermediate(*c.name, opts...)
	if err != nil {
		return err
	}
	if err := a.Save(*c.dir); err != nil {
		return err
	}
	fmt.Printf("%s: %s under %s, %s, until %s\n", *c.dir, a.Cert.Subject.CommonName, parent.Cert.Subject.CommonName, alg(a.Cert), day(a.Cert.NotAfter))
	return nil
}

func issue(args []string) error {
	c := flags("issue").withCA().withOut().withKey().withValid().withUse()
	opts := c.parse(args)
	if err := need(c.ca); err != nil {
		return err
	}
	names := c.fs.Args()
	if len(names) == 0 {
		return errors.New("issue: give the certificate's name")
	}
	a, err := ca.Load(*c.ca)
	if err != nil {
		return err
	}
	cert, err := a.Issue(names[0], append(opts, ca.Also(names[1:]...))...)
	if err != nil {
		return err
	}
	if err := cert.Save(*c.out, ca.Names(names[0]+".crt", names[0]+".key")); err != nil {
		return err
	}
	fmt.Printf("%s.crt, %s.key: %s, %s, until %s\n", filepath.Join(*c.out, names[0]), filepath.Join(*c.out, names[0]),
		strings.Join(sans(cert.Leaf), " "), alg(cert.Leaf), day(cert.Leaf.NotAfter))
	return nil
}

func request(args []string) error {
	c := flags("request").withOut().withKey()
	opts := c.parse(args)
	names := c.fs.Args()
	if len(names) == 0 {
		return errors.New("request: give the name to ask for")
	}
	key, err := ca.NewKey(opts...)
	if err != nil {
		return err
	}
	csr, err := ca.NewRequest(key, names[0], ca.Also(names[1:]...))
	if err != nil {
		return err
	}
	kp, err := ca.KeyPEM(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*c.out, 0o700); err != nil {
		return err
	}
	base := filepath.Join(*c.out, names[0])
	if err := os.WriteFile(base+".key", kp, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(base+".csr", csr, 0o644); err != nil { //nolint:gosec // G306: a certificate request is public
		return err
	}
	fmt.Printf("%s.key, %s.csr: send the .csr to the CA, keep the .key\n", base, base)
	return nil
}

func sign(args []string) error {
	c := flags("sign").withCA().withOut().withValid().withUse()
	c.asCA = c.fs.Bool("as-ca", false, "make an intermediate CA from the request")
	opts := c.parse(args)
	if err := need(c.ca); err != nil {
		return err
	}
	if c.fs.NArg() != 1 {
		return errors.New("sign: give one request file")
	}
	file := c.fs.Arg(0)
	b, err := os.ReadFile(file) //nolint:gosec // G304: the file named on the command line
	if err != nil {
		return err
	}
	a, err := ca.Load(*c.ca)
	if err != nil {
		return err
	}
	cert, err := a.Sign(b, opts...)
	if err != nil {
		return err
	}
	name := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	if err := cert.Save(*c.out, ca.Names(name+".crt", "")); err != nil {
		return err
	}
	fmt.Printf("%s.crt: %s, %s, until %s\n", filepath.Join(*c.out, name), what(cert.Leaf), alg(cert.Leaf), day(cert.Leaf.NotAfter))
	return nil
}

// first reads the first certificate in a file.
func first(file string) (*x509.Certificate, []*x509.Certificate, error) {
	b, err := os.ReadFile(file) //nolint:gosec // G304: the file named on the command line
	if err != nil {
		return nil, nil, err
	}
	certs, err := ca.ParseCerts(b)
	if err != nil {
		return nil, nil, err
	}
	return certs[0], certs[1:], nil
}

func revoke(args []string) error {
	c := flags("revoke").withCA()
	c.parse(args)
	if err := need(c.ca); err != nil {
		return err
	}
	if c.fs.NArg() != 1 {
		return errors.New("revoke: give one certificate file")
	}
	a, err := ca.Load(*c.ca)
	if err != nil {
		return err
	}
	cert, _, err := first(c.fs.Arg(0))
	if err != nil {
		return err
	}
	if err := cert.CheckSignatureFrom(a.Cert); err != nil {
		return fmt.Errorf("%s is not this CA's: %w", c.fs.Arg(0), err)
	}
	if err := a.Revoke(cert.SerialNumber); err != nil {
		return err
	}
	if err := a.Save(*c.ca); err != nil {
		return err
	}
	fmt.Printf("revoked %s (%x); %s is the new CRL\n", cert.Subject.CommonName, cert.SerialNumber, filepath.Join(*c.ca, "crl.pem"))
	return nil
}

func check(args []string) error {
	c := flags("check").withCA()
	c.parse(args)
	if err := need(c.ca); err != nil {
		return err
	}
	if c.fs.NArg() != 1 {
		return errors.New("check: give one certificate file")
	}
	a, err := ca.Load(*c.ca)
	if err != nil {
		return err
	}
	cert, chain, err := first(c.fs.Arg(0))
	if err != nil {
		return err
	}
	if err := a.Check(cert, chain...); err != nil {
		return err
	}
	fmt.Printf("%s: good, until %s\n", cert.Subject.CommonName, day(cert.NotAfter))
	return nil
}

func crl(args []string) error {
	c := flags("crl").withCA().withValid()
	opts := c.parse(args)
	if err := need(c.ca); err != nil {
		return err
	}
	a, err := ca.Load(*c.ca)
	if err != nil {
		return err
	}
	b, err := a.CRL(opts...)
	if err != nil {
		return err
	}
	// Kept as crl.pem too: Load reads it back, so CRL numbers keep going up.
	if err := os.WriteFile(filepath.Join(*c.ca, "crl.pem"), b, 0o644); err != nil { //nolint:gosec // G306: a revocation list is public
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}

func show(files []string) error {
	if len(files) == 0 {
		return errors.New("show: give files")
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a file named on the command line
		if err != nil {
			return err
		}
		fmt.Printf("%s:\n", f)
		for {
			var block *pem.Block
			block, b = pem.Decode(b)
			if block == nil {
				break
			}
			if err := showBlock(block); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
		}
	}
	return nil
}

func showBlock(block *pem.Block) error {
	switch block.Type {
	case "CERTIFICATE":
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		fmt.Printf("  certificate  %s\n", what(c))
		fmt.Printf("    issuer     %s\n", c.Issuer.CommonName)
		fmt.Printf("    key        %s\n", alg(c))
		fmt.Printf("    valid      %s to %s\n", day(c.NotBefore), day(c.NotAfter))
		fmt.Printf("    serial     %x\n", c.SerialNumber)
		if n := sans(c); len(n) > 0 {
			fmt.Printf("    names      %s\n", strings.Join(n, " "))
		}
		if p := permitted(c); len(p) > 0 {
			fmt.Printf("    permits    %s\n", strings.Join(p, " "))
		}
	case "CERTIFICATE REQUEST":
		r, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return err
		}
		a, _ := ca.AlgorithmOf(r.PublicKey)
		fmt.Printf("  request      %s, %s\n", r.Subject.CommonName, a)
		if n := names(r.DNSNames, r.IPAddresses, r.EmailAddresses, r.URIs); len(n) > 0 {
			fmt.Printf("    names      %s\n", strings.Join(n, " "))
		}
	case "X509 CRL":
		l, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return err
		}
		fmt.Printf("  CRL %d       by %s, next by %s, %d revoked\n", l.Number, l.Issuer.CommonName, day(l.NextUpdate), len(l.RevokedCertificateEntries))
		for _, e := range l.RevokedCertificateEntries {
			fmt.Printf("    %x  %s\n", e.SerialNumber, day(e.RevocationTime))
		}
	case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
		k, err := ca.ParseKey(pem.EncodeToMemory(block))
		if err != nil {
			return err
		}
		a, _ := ca.AlgorithmOf(k.Public())
		fmt.Printf("  private key  %s\n", a)
	default:
		fmt.Printf("  %s\n", block.Type)
	}
	return nil
}

// demo runs the whole thing in memory: a root, an intermediate, a server and
// a client certificate, a mutual TLS call between them, then a revocation.
func demo() error {
	root, err := ca.NewRoot("demo root CA", ca.Permit("demo.test", "127.0.0.0/8"))
	if err != nil {
		return err
	}
	inter, err := root.NewIntermediate("demo issuing CA")
	if err != nil {
		return err
	}
	fmt.Printf("root          %s, %s, until %s, permits %s\n", root.Cert.Subject.CommonName, alg(root.Cert), day(root.Cert.NotAfter), strings.Join(permitted(root.Cert), " "))
	fmt.Printf("intermediate  %s, %s, until %s\n", inter.Cert.Subject.CommonName, alg(inter.Cert), day(inter.Cert.NotAfter))

	srv, err := inter.Issue("api.demo.test", ca.Also("127.0.0.1"), ca.ServerOnly)
	if err != nil {
		return err
	}
	cli, err := inter.Issue("worker.demo.test", ca.ClientOnly, ca.Key(ca.MLDSA65))
	if err != nil {
		return err
	}
	fmt.Printf("server        %s, %s, until %s\n", strings.Join(sans(srv.Leaf), " "), alg(srv.Leaf), day(srv.Leaf.NotAfter))
	fmt.Printf("client        %s, %s (post-quantum), until %s\n", strings.Join(sans(cli.Leaf), " "), alg(cli.Leaf), day(cli.Leaf.NotAfter))

	if _, err := inter.Issue("api.other.test"); err != nil {
		fmt.Printf("refused       api.other.test: %v\n", err)
	}

	l, err := tls.Listen("tcp", "127.0.0.1:0", srv.MutualTLS())
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				t := conn.(*tls.Conn)
				if t.Handshake() != nil {
					return
				}
				_, _ = fmt.Fprintf(conn, "hello, %s\n", t.ConnectionState().PeerCertificates[0].Subject.CommonName)
			}()
		}
	}()
	call := func() (string, error) {
		cfg := cli.ClientTLS()
		cfg.ServerName = "api.demo.test"
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", l.Addr().String(), cfg)
		if err != nil {
			return "", err
		}
		defer func() { _ = conn.Close() }()
		b, err := io.ReadAll(conn)
		return strings.TrimSpace(string(b)), err
	}
	got, err := call()
	if err != nil {
		return err
	}
	fmt.Printf("mutual TLS    %s\n", got)

	if err := inter.Revoke(cli.Leaf.SerialNumber); err != nil {
		return err
	}
	fmt.Printf("revoked       %s: Check says %v\n", cli.Leaf.Subject.CommonName, inter.Check(cli.Leaf))
	b, err := inter.CRL()
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	list, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return err
	}
	fmt.Printf("CRL           number %d, %d revoked, next by %s\n", list.Number, len(list.RevokedCertificateEntries), day(list.NextUpdate))
	return nil
}

func alg(c *x509.Certificate) string {
	a, err := ca.AlgorithmOf(c.PublicKey)
	if err != nil {
		return "?"
	}
	return a.String()
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// what says what a certificate is: its name and its kind.
func what(c *x509.Certificate) string {
	switch {
	case c.IsCA && c.CheckSignatureFrom(c) == nil:
		return c.Subject.CommonName + " (root CA)"
	case c.IsCA:
		return c.Subject.CommonName + " (intermediate CA)"
	}
	var use []string
	for _, u := range c.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth:
			use = append(use, "server")
		case x509.ExtKeyUsageClientAuth:
			use = append(use, "client")
		}
	}
	return c.Subject.CommonName + " (" + strings.Join(use, ", ") + ")"
}

func sans(c *x509.Certificate) []string {
	return names(c.DNSNames, c.IPAddresses, c.EmailAddresses, c.URIs)
}

func names[U fmt.Stringer](dns []string, ips []net.IP, emails []string, uris []U) []string {
	out := append([]string{}, dns...)
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	out = append(out, emails...)
	for _, u := range uris {
		out = append(out, u.String())
	}
	return out
}

func permitted(c *x509.Certificate) []string {
	out := append([]string{}, c.PermittedDNSDomains...)
	for _, n := range c.PermittedIPRanges {
		out = append(out, n.String())
	}
	for _, e := range c.PermittedEmailAddresses {
		out = append(out, "@"+strings.TrimPrefix(e, "@"))
	}
	return out
}
