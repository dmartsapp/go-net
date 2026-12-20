package ca

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The files the CA writes must work for people without go-net: these tests
// hand them to openssl (OpenSSL 3 or newer; $OPENSSL picks which), and take
// openssl's keys, requests and CAs back. ML-DSA needs OpenSSL 3.5.

// openssl finds an OpenSSL 3+, or skips the test.
func openssl(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("OPENSSL")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("openssl"); err != nil {
			t.Skip("no openssl")
		}
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil || !bytes.HasPrefix(out, []byte("OpenSSL ")) || bytes.HasPrefix(out, []byte("OpenSSL 1.")) {
		t.Skipf("%s is not OpenSSL 3 or newer: %s", bin, bytes.TrimSpace(out))
	}
	return bin
}

// run runs openssl and returns what it printed, failing the test if it fails.
func run(t *testing.T, bin string, args ...string) string {
	t.Helper()
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// genpkey is what openssl genpkey takes to make a key of a.
var genpkey = map[Algorithm][]string{
	P256:    {"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"},
	P384:    {"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"},
	P521:    {"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"},
	Ed25519: {"-algorithm", "ED25519"},
	MLDSA65: {"-algorithm", "ML-DSA-65"},
	MLDSA87: {"-algorithm", "ML-DSA-87"},
	RSA4096: {"-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"},
}

func write(t *testing.T, path string, b []byte) string {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOpenSSL(t *testing.T) {
	bin := openssl(t)
	algs := string(run(t, bin, "list", "-signature-algorithms"))
	for _, alg := range []Algorithm{P256, P384, P521, Ed25519, MLDSA65, MLDSA87, RSA4096} {
		t.Run(alg.String(), func(t *testing.T) {
			if alg == RSA4096 && testing.Short() {
				t.Skip("RSA-4096 keys are slow to make")
			}
			if (alg == MLDSA65 || alg == MLDSA87) && !strings.Contains(algs, alg.String()) {
				t.Skipf("this openssl has no %s", alg)
			}
			dir := t.TempDir()
			at := func(f string) string { return filepath.Join(dir, f) }

			// Ours, read by openssl: the chain verifies for its names and use.
			root := must(NewRoot("interop root", Key(alg)))
			inter := must(root.NewIntermediate("interop issuing", Key(alg)))
			leaf := must(inter.Issue("api.test", Key(alg), Also("10.0.0.5")))
			if err := root.Save(at("root")); err != nil {
				t.Fatal(err)
			}
			if err := leaf.Save(dir, Names("api.crt", "api.key")); err != nil {
				t.Fatal(err)
			}
			rootPEM := filepath.Join(at("root"), "ca.crt")
			interPEM := write(t, at("inter.pem"), CertPEM(inter.Cert))
			leafPEM := write(t, at("leaf.pem"), CertPEM(leaf.Leaf))
			verify := []string{"verify", "-CAfile", rootPEM, "-untrusted", interPEM}
			run(t, bin, append(verify, "-purpose", "sslserver", "-verify_hostname", "api.test", leafPEM)...)
			run(t, bin, append(verify, "-purpose", "sslclient", "-verify_ip", "10.0.0.5", leafPEM)...)
			// api.crt holds the whole chain; openssl reads every certificate in it.
			if n := strings.Count(run(t, bin, "crl2pkcs7", "-nocrl", "-certfile", at("api.crt")), "BEGIN PKCS7"); n != 1 {
				t.Errorf("api.crt: %d PKCS7 blocks", n)
			}

			// The keys: openssl reads them, and they match their certificates.
			for key, cert := range map[string]string{at("api.key"): leafPEM, filepath.Join(at("root"), "ca.key"): rootPEM} {
				pub := run(t, bin, "pkey", "-in", key, "-pubout")
				if want := run(t, bin, "x509", "-in", cert, "-pubkey", "-noout"); pub != want {
					t.Errorf("%s: openssl's public key\n%s\nis not the certificate's\n%s", key, pub, want)
				}
			}

			// A revocation: openssl checks the CRL's signature, then refuses the certificate.
			if err := inter.Revoke(leaf.Leaf.SerialNumber); err != nil {
				t.Fatal(err)
			}
			crl := write(t, at("crl.pem"), must(inter.CRL()))
			if out := run(t, bin, "crl", "-in", crl, "-CAfile", interPEM, "-noout"); !strings.Contains(out, "verify OK") {
				t.Errorf("openssl crl: %s", out)
			}
			out, err := exec.Command(bin, append(verify, "-crl_check", "-CRLfile", crl, leafPEM)...).CombinedOutput()
			if err == nil || !strings.Contains(string(out), "revoked") {
				t.Errorf("a revoked certificate verified: %v\n%s", err, out)
			}

			// openssl's, signed by ours: a key and a request made by openssl.
			okey := at("web.key")
			run(t, bin, append(append([]string{"genpkey"}, genpkey[alg]...), "-out", okey)...)
			key, err := ParseKey(must(os.ReadFile(okey)))
			if err != nil {
				t.Fatalf("openssl's key: %v", err)
			}
			if a, _ := AlgorithmOf(key.Public()); a != alg {
				t.Errorf("openssl's key reads as %s", a)
			}
			if alg == MLDSA65 || alg == MLDSA87 {
				mldsaTampered(t, must(os.ReadFile(okey)))
			}
			csr := at("web.csr")
			run(t, bin, "req", "-new", "-key", okey, "-subj", "/CN=web.test", "-addext", "subjectAltName=DNS:web.test,DNS:www.web.test", "-out", csr)
			signed, err := inter.Sign(must(os.ReadFile(csr)))
			if err != nil {
				t.Fatalf("signing openssl's request: %v", err)
			}
			run(t, bin, append(verify, "-purpose", "sslserver", "-verify_hostname", "www.web.test",
				write(t, at("web.pem"), CertPEM(signed.Leaf)))...)

			// openssl's CA, loaded and used by ours.
			odir := at("openssl-ca")
			if err := os.Mkdir(odir, 0o700); err != nil {
				t.Fatal(err)
			}
			run(t, bin, append(append([]string{"genpkey"}, genpkey[alg]...), "-out", filepath.Join(odir, "ca.key"))...)
			run(t, bin, "req", "-x509", "-new", "-key", filepath.Join(odir, "ca.key"), "-subj", "/CN=openssl root", "-days", "30",
				"-addext", "basicConstraints=critical,CA:true", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
				"-out", filepath.Join(odir, "ca.crt"))
			oca, err := Load(odir)
			if err != nil {
				t.Fatalf("loading openssl's CA: %v", err)
			}
			got := must(oca.Issue("from-openssl.test"))
			run(t, bin, "verify", "-CAfile", filepath.Join(odir, "ca.crt"), "-purpose", "sslserver",
				"-verify_hostname", "from-openssl.test", write(t, at("from.pem"), CertPEM(got.Leaf)))
		})
	}
}

// pkcs8 and mldsaBoth are PKCS#8 and ML-DSA's "seed and expanded key" form,
// as internal/pki reads them.
type pkcs8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

type mldsaBoth struct {
	Seed     []byte
	Expanded []byte
}

// mldsaTampered changes K in the expanded half of openssl's ML-DSA key: the
// seed no longer makes that key, so it must not load.
func mldsaTampered(t *testing.T, key []byte) {
	t.Helper()
	block, _ := pem.Decode(key)
	var p pkcs8
	var both mldsaBoth
	if _, err := asn1.Unmarshal(block.Bytes, &p); err != nil {
		t.Fatal(err)
	}
	if _, err := asn1.Unmarshal(p.PrivateKey, &both); err != nil {
		t.Fatalf("openssl's ML-DSA key is not seed and expanded key: %v", err)
	}
	both.Expanded[40] ^= 1
	p.PrivateKey = must(asn1.Marshal(both))
	der := must(asn1.Marshal(p))
	if _, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Error("an ML-DSA key whose seed and expanded key differ loaded")
	}
}
