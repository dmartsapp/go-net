package ca

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Other tools' layouts, written here and read back: mkcert's, openssl's
// demoCA, cfssl's, and a CA kept as rootCA.crt and rootCA.key.
func TestNamesLayouts(t *testing.T) {
	root := must(NewRoot("root"))
	inter := must(root.NewIntermediate("inter"))
	leaf := must(inter.Issue("web.test"))
	for _, l := range []struct{ name, cert, key string }{
		{"mkcert", "rootCA.pem", "rootCA-key.pem"},
		{"openssl demoCA", "cacert.pem", "private/cakey.pem"},
		{"crt and key", "rootCA.crt", "rootCA.key"},
	} {
		dir := t.TempDir()
		if err := root.Save(dir, Names(l.cert, l.key)); err != nil {
			t.Fatalf("%s: %v", l.name, err)
		}
		back, err := Load(dir, Names(l.cert, l.key))
		if err != nil || !back.Cert.Equal(root.Cert) {
			t.Errorf("%s: %v", l.name, err)
		}
		if _, err := Load(dir); err == nil {
			t.Errorf("%s: loaded with the default names", l.name)
		}
	}
	dir := t.TempDir()
	if err := leaf.Save(dir, Names("web.pem", "web-key.pem")); err != nil { // cfssl's
		t.Fatal(err)
	}
	back, err := LoadCert(dir, Names("web.pem", "web-key.pem"))
	if err != nil || !back.Leaf.Equal(leaf.Leaf) || back.Key == nil || len(back.Chain) != 2 {
		t.Errorf("cfssl layout: %v", err)
	}

	// Absolute names, the directory left out: a certificate and its key in
	// two trees.
	certs, keys := filepath.Join(t.TempDir(), "certs"), filepath.Join(t.TempDir(), "private")
	if err := leaf.Save("", Names(filepath.Join(certs, "web.pem"), filepath.Join(keys, "web.key"))); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(keys); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o700) { // Windows has no such modes
		t.Errorf("key folder: %v", err)
	}
	if _, err := LoadCert("/elsewhere", Names(filepath.Join(certs, "web.pem"), filepath.Join(keys, "web.key"))); err != nil {
		t.Errorf("absolute names: %v", err)
	}
}

// Wrong options are errors, never ignored; nil ones are skipped.
func TestFileOptionErrors(t *testing.T) {
	root := must(NewRoot("root"))
	leaf := must(root.Issue("leaf.test"))
	dir := t.TempDir()
	if err := root.Save(dir, nil); err != nil {
		t.Fatalf("nil option: %v", err)
	}
	if err := leaf.Save(dir, nil); err != nil {
		t.Fatalf("nil option: %v", err)
	}
	for name, err := range map[string]error{
		"Names twice":          root.Save(dir, Names("a.crt", "a.key"), Names("b.crt", "b.key")),
		"empty cert name":      root.Save(dir, Names("", "a.key")),
		"CA with no key file":  root.Save(dir, Names("a.crt", "")),
		"CRLFile empty":        root.Save(dir, CRLFile("")),
		"CRLFile twice":        root.Save(dir, CRLFile("a.crl"), CRLFile("b.crl")),
		"CRLFile on a leaf":    leaf.Save(dir, CRLFile("a.crl")),
		"leaf key not named":   leaf.Save(dir, Names("x.crt", "")),
		"Load CA with no key":  second(Load(dir, Names("ca.crt", ""))),
		"LoadCert CRLFile":     second(LoadCert(dir, CRLFile("crl.pem"))),
		"Load a leaf":          second(Load(dir, Names("cert.crt", "cert.key"))),
		"LoadCert a CA":        second(LoadCert(dir, Names("ca.crt", "ca.key"))),
		"named key missing":    second(LoadCert(dir, Names("cert.crt", "missing.key"))),
		"Load Names twice":     second(Load(dir, Names("ca.crt", "ca.key"), Names("ca.crt", "ca.key"))),
		"LoadCert empty names": second(LoadCert(dir, Names("", ""))),
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "x.crt")); err == nil {
		t.Error("a refused Save wrote the certificate")
	}

	// A key that is not named, and not there: the certificate alone, as
	// before. Names with no key name: the certificate alone, even with a
	// key beside it.
	if err := os.Remove(filepath.Join(dir, "cert.key")); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadCert(dir); err != nil || c.Key != nil {
		t.Errorf("no key file: %v", err)
	}
	if err := leaf.Save(dir); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadCert(dir, Names("cert.crt", "")); err != nil || c.Key != nil {
		t.Errorf("certificate only: %v", err)
	}
}

// Save replaces only what is its own.
func TestSaveGuards(t *testing.T) {
	root := must(NewRoot("root"))
	inter := must(root.NewIntermediate("inter"))

	// Two CAs, one directory, the default names: the second is refused,
	// and nothing of it is written.
	dir := t.TempDir()
	if err := root.Save(dir); err != nil {
		t.Fatal(err)
	}
	err := inter.Save(dir)
	if err == nil || !strings.Contains(err.Error(), `"root"`) {
		t.Fatalf("second CA over the first: %v", err)
	}
	if back := must(Load(dir)); !back.Cert.Equal(root.Cert) {
		t.Fatal("the root's files were replaced")
	}

	// The same CA saved again, with revocations: allowed, and kept.
	gone := must(root.Issue("gone.test"))
	if err := root.Revoke(gone.Leaf.SerialNumber); err != nil {
		t.Fatal(err)
	}
	if err := root.Save(dir); err != nil {
		t.Fatal(err)
	}

	// The second CA under its own names: crl.pem is the root's, so its own
	// list needs CRLFile - on Save, even with nothing revoked, and on Load.
	err = inter.Save(dir, Names("inter.crt", "inter.key"))
	if err == nil || !strings.Contains(err.Error(), "CRLFile") {
		t.Fatalf("over another CA's CRL: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "inter.crt")); err == nil {
		t.Fatal("a refused Save wrote the certificate")
	}
	under := must(inter.Issue("under.test"))
	if err := inter.Revoke(under.Leaf.SerialNumber); err != nil {
		t.Fatal(err)
	}
	opts := []FileOption{Names("inter.crt", "inter.key"), CRLFile("inter.crl")}
	if err := inter.Save(dir, opts...); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, Names("inter.crt", "inter.key")); err == nil || !strings.Contains(err.Error(), "CRLFile") {
		t.Errorf("Load with another CA's CRL: %v", err)
	}
	ib, rb := must(Load(dir, opts...)), must(Load(dir))
	if !ib.IsRevoked(under.Leaf.SerialNumber) || ib.IsRevoked(gone.Leaf.SerialNumber) ||
		!rb.IsRevoked(gone.Leaf.SerialNumber) || rb.IsRevoked(under.Leaf.SerialNumber) {
		t.Error("each CA's revocations, kept apart")
	}

	// Leaves: the default names hold one; a renewal replaces it, another
	// certificate does not.
	dir = t.TempDir()
	api := must(inter.Issue("api.test", Also("10.0.0.5")))
	if err := api.Save(dir); err != nil {
		t.Fatal(err)
	}
	if err := must(inter.Issue("web.test")).Save(dir); err == nil {
		t.Error("another certificate over the first")
	}
	if err := must(inter.Issue("api.test")).Save(dir); err == nil {
		t.Error("a certificate with fewer names counted as a renewal")
	}
	renewed := must(inter.Issue("api.test", Also("10.0.0.5")))
	if err := renewed.Save(dir); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if c := must(LoadCert(dir)); !c.Leaf.Equal(renewed.Leaf) || c.Key == nil {
		t.Error("the renewal was not saved")
	}

	// A key with no certificate beside it: only the same key is replaced.
	dir = t.TempDir()
	_, other, _ := must(inter.Issue("other.test")).PEM()
	if err := os.WriteFile(filepath.Join(dir, "cert.key"), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := api.Save(dir); err == nil {
		t.Error("another key replaced")
	}
	_, own, _ := api.PEM()
	if err := os.WriteFile(filepath.Join(dir, "cert.key"), own, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := api.Save(dir); err != nil {
		t.Errorf("its own key: %v", err)
	}

	// Something that is not a certificate is not replaced either.
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cert.crt"), []byte("notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := api.Save(dir); err == nil {
		t.Error("replaced a file that holds no certificate")
	}

	// A certificate signed from a request has no key here: it is saved
	// alone, and a CA's (AsCA) can be, for its owner to Load with its key.
	key := must(NewKey())
	req := must(NewRequest(key, "sub CA"))
	sub := must(root.Sign(req, AsCA))
	dir = t.TempDir()
	if err := sub.Save(dir, Names("sub.crt", "")); err != nil {
		t.Fatal(err)
	}
	kp := must(KeyPEM(key))
	if err := os.WriteFile(filepath.Join(dir, "sub.key"), kp, 0o600); err != nil {
		t.Fatal(err)
	}
	if a, err := Load(dir, Names("sub.crt", "sub.key")); err != nil || !a.Cert.Equal(sub.Leaf) {
		t.Errorf("Load the signed CA with its key: %v", err)
	}
}

func second[T any](_ T, err error) error { return err }
