package multipath

import (
	"bufio"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// sysfs builds the sysfs tree a manifest in testdata describes, in a
// temporary directory, and returns its root. A manifest's lines:
//
//	# a comment
//	= NAME value       ${NAME} stands for value in the lines after it
//	d path             a directory
//	f path value       a file; "\n" in value is a newline
//	x path hex         a file of these bytes (binary attributes, VPD pages)
//	l path target      a link to target, both from the root; written relative,
//	                   as sysfs's own are
//
// capture.sh writes the same format from a real /sys.
func sysfs(t *testing.T, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("sysfs names have colons (3:0:0:0), which Windows file names cannot")
	}
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "sys")
	vars := map[string]string{}
	expand := func(s string) string {
		return os.Expand(s, func(k string) string {
			v, ok := vars[k]
			if !ok {
				t.Fatalf("%s: ${%s} is not defined", name, k)
			}
			return v
		})
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		op, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		if op == "=" {
			k, v, _ := strings.Cut(rest, " ")
			vars[k] = expand(strings.TrimSpace(v))
			continue
		}
		p, arg, _ := strings.Cut(expand(rest), " ")
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		switch op {
		case "d":
			err = os.MkdirAll(full, 0o755)
		case "f":
			err = os.WriteFile(full, []byte(strings.ReplaceAll(arg, `\n`, "\n")+"\n"), 0o644)
		case "x":
			var data []byte
			if data, err = hex.DecodeString(strings.ReplaceAll(arg, " ", "")); err == nil {
				err = os.WriteFile(full, data, 0o644)
			}
		case "l":
			var rel string
			if rel, err = filepath.Rel(filepath.Dir(full), filepath.Join(root, filepath.FromSlash(arg))); err == nil {
				err = os.Symlink(rel, full)
			}
		default:
			t.Fatalf("%s:%d: %q is not d, f, x, l or =", name, n, op)
		}
		if err != nil {
			t.Fatalf("%s:%d: %v", name, n, err)
		}
	}
	return root
}
