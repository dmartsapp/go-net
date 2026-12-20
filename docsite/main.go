// Command docsite builds go-net's documentation site: a page for each module,
// from its doc comments and its Example functions, with every name that
// refers to another part of the documentation linked to it.
//
//	go run . -root .. -out ../_site            # build
//	go run . -root .. -out ../_site -strict    # and fail if anything exported has no example
//
// It reads each module as it builds on Linux (where every function, AsRoot
// ones included, has its full documentation), with the standard library only.
package main

import (
	"cmp"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/doc"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

//go:embed assets
var assets embed.FS

const (
	repoPath = "github.com/dmartsapp/go-net"
	repoURL  = "https://github.com/dmartsapp/go-net"
)

// groups is the order the modules are shown in, as the README has them.
var groups = []struct {
	Title   string
	Modules []string
}{
	{"Checks", []string{"ping", "telnet", "udp", "web", "dns", "speed"}},
	{"The machine's network", []string{"iface", "addr", "route", "neigh", "ipvs", "wg", "netlink"}},
	{"Storage", []string{"multipath"}},
	{"Clusters", []string{"raft"}},
	{"Certificates", []string{"ca"}},
}

type module struct {
	Name, Path, Version, Synopsis, Group string
	Fset                                 *token.FileSet
	Pkg                                  *doc.Package
	Imports                              map[string]string // local name -> path, over the module's files
	Comments                             []*ast.CommentGroup
	Symbols                              map[string]string // "Name" or "Type.Method" -> kind
}

func main() {
	root := flag.String("root", "..", "the go-net checkout")
	out := flag.String("out", "_site", "where the site is written")
	strict := flag.Bool("strict", false, "fail if an exported function, type or method has no example")
	flag.Parse()

	var mods []*module
	byName := map[string]*module{}
	for _, g := range groups {
		for _, name := range g.Modules {
			m, err := load(*root, name)
			if err != nil {
				fail(err)
			}
			m.Group = g.Title
			mods = append(mods, m)
			byName[name] = m
		}
	}

	missing := 0
	for _, m := range mods {
		for _, s := range withoutExamples(m.Pkg) {
			fmt.Fprintf(os.Stderr, "no example: %s.%s\n", m.Name, s)
			missing++
		}
	}

	s := &site{mods: mods, byName: byName}
	if err := s.write(*out); err != nil {
		fail(err)
	}
	fmt.Printf("docsite: %d modules written to %s; %d exported names without an example\n", len(mods), *out, missing)
	if *strict && missing > 0 {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "docsite:", err)
	os.Exit(1)
}

// load reads the module in root/name as it builds on linux/amd64, its tests
// (and so its examples) with it.
func load(root, name string) (*module, error) {
	dir := filepath.Join(root, name)
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "linux", "amd64", false
	bp, err := ctx.ImportDir(dir, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	m := &module{Name: name, Path: repoPath + "/" + name, Fset: token.NewFileSet(), Imports: map[string]string{}, Symbols: map[string]string{}}
	var files []*ast.File
	for _, list := range [][]string{bp.GoFiles, bp.TestGoFiles, bp.XTestGoFiles} {
		for _, f := range list {
			af, err := parser.ParseFile(m.Fset, filepath.Join(dir, f), nil, parser.ParseComments)
			if err != nil {
				return nil, err
			}
			files = append(files, af)
			if !strings.HasSuffix(f, "_test.go") {
				m.Comments = append(m.Comments, af.Comments...)
				for _, im := range af.Imports {
					p := strings.Trim(im.Path.Value, `"`)
					m.Imports[importName(im, p)] = p
				}
			}
		}
	}
	slices.SortFunc(m.Comments, func(a, b *ast.CommentGroup) int { return cmp.Compare(a.Pos(), b.Pos()) })
	m.Pkg, err = doc.NewFromFiles(m.Fset, files, m.Path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	m.Synopsis = m.Pkg.Synopsis(m.Pkg.Doc)
	m.Version = latestTag(root, name)
	for _, v := range append(m.Pkg.Consts, m.Pkg.Vars...) {
		for _, n := range v.Names {
			m.Symbols[n] = "value"
		}
	}
	for _, f := range m.Pkg.Funcs {
		m.Symbols[f.Name] = "func"
	}
	for _, t := range m.Pkg.Types {
		m.Symbols[t.Name] = "type"
		for _, v := range append(t.Consts, t.Vars...) {
			for _, n := range v.Names {
				m.Symbols[n] = "value"
			}
		}
		for _, f := range t.Funcs {
			m.Symbols[f.Name] = "func"
		}
		for _, f := range t.Methods {
			m.Symbols[t.Name+"."+f.Name] = "method"
		}
	}
	return m, nil
}

// importName is the name a file refers to an import by.
func importName(im *ast.ImportSpec, path string) string {
	if im.Name != nil {
		return im.Name.Name
	}
	base := filepath.Base(path)
	if len(base) > 1 && base[0] == 'v' && strings.Trim(base[1:], "0123456789") == "" {
		base = filepath.Base(filepath.Dir(path)) // math/rand/v2
	}
	return base
}

func latestTag(root, name string) string {
	b, err := exec.Command("git", "-C", root, "tag", "-l", name+"/v*", "--sort=-v:refname").Output() //nolint:gosec // G204: git, given the repository and a module name of our own
	if err != nil {
		return ""
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return strings.TrimPrefix(first, name+"/")
}

// withoutExamples lists the exported functions, types and methods that have
// no Example function.
func withoutExamples(p *doc.Package) []string {
	var out []string
	for _, f := range p.Funcs {
		if len(f.Examples) == 0 {
			out = append(out, f.Name)
		}
	}
	for _, t := range p.Types {
		if len(t.Examples) == 0 {
			out = append(out, t.Name)
		}
		for _, f := range t.Funcs {
			if len(f.Examples) == 0 {
				out = append(out, f.Name)
			}
		}
		for _, f := range t.Methods {
			if len(f.Examples) == 0 {
				out = append(out, t.Name+"."+f.Name)
			}
		}
	}
	return out
}

// searchEntry is one name in search.json.
type searchEntry struct {
	Name     string `json:"n"`
	Kind     string `json:"k"`
	URL      string `json:"u"`
	Synopsis string `json:"s,omitempty"`
}

func (s *site) searchIndex() ([]byte, error) {
	var list []searchEntry
	add := func(m *module, name, kind, docText string) {
		list = append(list, searchEntry{Name: m.Name + "." + name, Kind: kind, URL: m.Name + "/#" + name, Synopsis: m.Pkg.Synopsis(docText)})
	}
	for _, m := range s.mods {
		list = append(list, searchEntry{Name: m.Name, Kind: "module", URL: m.Name + "/", Synopsis: m.Synopsis})
		for _, f := range m.Pkg.Funcs {
			add(m, f.Name, "func", f.Doc)
		}
		for _, t := range m.Pkg.Types {
			add(m, t.Name, "type", t.Doc)
			for _, f := range t.Funcs {
				add(m, f.Name, "func", f.Doc)
			}
			for _, f := range t.Methods {
				add(m, t.Name+"."+f.Name, "method", f.Doc)
			}
		}
		for _, v := range append(m.Pkg.Consts, m.Pkg.Vars...) {
			for _, n := range v.Names {
				add(m, n, "value", v.Doc)
			}
		}
	}
	return json.Marshal(list)
}
