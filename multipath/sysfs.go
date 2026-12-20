package multipath

import (
	"io/fs"
	"math"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// tree reads a sysfs tree - the system's /sys, or a copy - through an os.Root,
// so nothing it follows can leave the tree. sysfs's own links are relative
// and stay inside it.
type tree struct {
	r *os.Root
}

func openTree(dir string) (*tree, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &tree{r: r}, nil
}

func (t *tree) close() { _ = t.r.Close() }

// read is an attribute's value without the trailing newline and spaces; ""
// when it is missing or cannot be read.
func (t *tree) read(name string) string {
	b, err := t.r.ReadFile(name)
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(b), " \t\r\n\x00")
}

// bytes is a binary attribute's content; nil when missing.
func (t *tree) bytes(name string) []byte {
	b, err := t.r.ReadFile(name)
	if err != nil {
		return nil
	}
	return b
}

// list is a directory's entries, sorted naturally (host2 before host10); nil
// when it is missing.
func (t *tree) list(name string) []string {
	entries, err := fs.ReadDir(t.r.FS(), name)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.SortFunc(names, natural)
	return names
}

// real is name with every link in it followed - sysfs's realpath, relative to
// the tree's root - or "" when it cannot be followed.
func (t *tree) real(name string) string {
	parts := strings.Split(path.Clean(name), "/")
	cur := ""
	for hops := 0; len(parts) > 0; {
		p := parts[0]
		parts = parts[1:]
		switch p {
		case "", ".":
			continue
		case "..":
			cur = parent(cur)
			continue
		}
		next := path.Join(cur, p)
		fi, err := t.r.Lstat(next)
		if err != nil {
			return ""
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > 40 {
			return ""
		}
		target, err := t.r.Readlink(next)
		if err != nil || path.IsAbs(target) {
			return ""
		}
		parts = append(strings.Split(target, "/"), parts...)
	}
	return cur
}

func parent(p string) string {
	d := path.Dir(p)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

// component is the last element of a real path that matches re, or "".
func component(real string, re *regexp.Regexp) string {
	parts := strings.Split(real, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if re.MatchString(parts[i]) {
			return parts[i]
		}
	}
	return ""
}

var (
	reHost = regexp.MustCompile(`^host[0-9]+$`)
	rePCI  = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
)

// card is the PCI address in a real path: the device the rest hangs off.
func card(real string) string { return component(real, rePCI) }

// slot is a PCI address without its function: the card itself.
func slot(pci string) string {
	if i := strings.LastIndexByte(pci, '.'); i > 0 {
		return pci[:i]
	}
	return pci
}

// number reads an integer attribute, decimal or 0x-hex; -1 when it is
// missing, unreadable, or all ones (what drivers report for a counter they do
// not keep).
func number(s string) int64 {
	if s == "" {
		return -1
	}
	u, err := strconv.ParseUint(s, 0, 64)
	if err != nil || u > math.MaxInt64 || u == math.MaxUint32 && s == "0xffffffff" {
		return -1
	}
	return int64(u)
}

// count is number for a counter that is 0 when it cannot be read.
func count(s string) int64 {
	if n := number(s); n > 0 {
		return n
	}
	return 0
}

// wwn writes a world-wide name as 16 hex digits in pairs
// (21:00:00:24:ff:3a:4b:5c), from the kernel's 0x21000024ff3a4b5c form; ""
// for none (0, all ones, unreadable).
func wwn(s string) string {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	s = strings.ReplaceAll(s, ":", "")
	if s == "" {
		return ""
	}
	u, err := strconv.ParseUint(s, 16, 64)
	if err != nil || u == 0 || u == 1<<64-1 {
		return ""
	}
	h := strconv.FormatUint(u, 16)
	h = strings.Repeat("0", 16-len(h)) + h
	var b strings.Builder
	for i := 0; i < 16; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// natural compares names with their numbers as numbers: host2 < host10,
// 3:0:2:1 < 3:0:10:0.
func natural(a, b string) int {
	for a != "" && b != "" {
		da, db := isDigit(a[0]), isDigit(b[0])
		if da && db {
			i, j := digits(a), digits(b)
			na, nb := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
			if len(na) != len(nb) {
				return len(na) - len(nb)
			}
			if c := strings.Compare(na, nb); c != 0 {
				return c
			}
			a, b = a[i:], b[j:]
			continue
		}
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		a, b = a[1:], b[1:]
	}
	return len(a) - len(b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func digits(s string) int {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return i
}
