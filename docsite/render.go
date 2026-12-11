package main

import (
	"bytes"
	"go/ast"
	"go/doc/comment"
	"go/format"
	"go/parser"
	"go/printer"
	"go/scanner"
	"go/token"
	"html"
	"regexp"
	"strings"
)

// predeclared are Go's own types, shown as types in code.
var predeclared = map[string]bool{}

func init() {
	for _, t := range strings.Fields("any bool byte comparable complex64 complex128 error float32 float64 int int8 int16 int32 int64 rune string uint uint8 uint16 uint32 uint64 uintptr") {
		predeclared[t] = true
	}
}

// urlFor is where name (or Type.Method) in the package at path is documented,
// from a module page: this site for a go-net module, pkg.go.dev for the rest.
func (s *site) urlFor(from *module, path, name string) string {
	if mod, ok := strings.CutPrefix(path, repoPath+"/"); ok {
		m := s.byName[mod]
		if m == nil {
			return ""
		}
		if _, ok := m.Symbols[name]; !ok && name != "" {
			return ""
		}
		if m == from {
			return "#" + name
		}
		return "../" + mod + "/#" + name
	}
	u := "https://pkg.go.dev/" + path
	if name != "" {
		u += "#" + name
	}
	return u
}

type tok struct {
	off, end int
	tok      token.Token
}

// code renders Go source as highlighted HTML: keywords, strings, comments and
// numbers marked; a package's names (pkg.Name) linked where they are
// documented, and m's own names (bare) linked to their place on its page -
// except self, the declaration being shown.
func (s *site) code(src string, m *module, imports map[string]string, self string) string {
	return s.highlight(src, m, imports, self, nil)
}

// declCode is code for a declaration: m's names in it are linked, but not
// the names it defines (its own, its fields', its parameters').
func (s *site) declCode(src string, m *module, self string) string {
	return s.highlight(src, m, m.Imports, self, defOffsets(src))
}

// defOffsets are where src, a declaration, defines names.
func defOffsets(src string) map[int]bool {
	const head = "package p\n"
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", head+src, 0)
	if err != nil {
		return map[int]bool{}
	}
	tf := fset.File(f.Pos())
	defs := map[int]bool{}
	def := func(id *ast.Ident) {
		if id != nil {
			defs[tf.Offset(id.Pos())-len(head)] = true
		}
	}
	fields := func(l *ast.FieldList) {
		if l == nil {
			return
		}
		for _, fl := range l.List {
			for _, n := range fl.Names {
				def(n)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			def(n.Name)
			fields(n.Recv)
		case *ast.FuncType:
			fields(n.TypeParams)
			fields(n.Params)
			fields(n.Results)
		case *ast.StructType:
			fields(n.Fields)
		case *ast.InterfaceType:
			fields(n.Methods)
		case *ast.TypeSpec:
			def(n.Name)
		case *ast.ValueSpec:
			for _, id := range n.Names {
				def(id)
			}
		}
		return true
	})
	return defs
}

// highlight renders code; with defs (a declaration) m's bare names are linked,
// except at those offsets; without (an example) only pkg.Name ones are.
func (s *site) highlight(src string, m *module, imports map[string]string, self string, defs map[int]bool) string {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var sc scanner.Scanner
	sc.Init(file, []byte(src), nil, scanner.ScanComments)
	var toks []tok
	for {
		pos, t, lit := sc.Scan()
		if t == token.EOF {
			break
		}
		if t == token.SEMICOLON && lit == "\n" {
			continue // inserted, not in the source
		}
		off := file.Offset(pos)
		n := len(lit)
		if n == 0 {
			n = len(t.String())
		}
		if off+n > len(src) {
			n = len(src) - off
		}
		toks = append(toks, tok{off, off + n, t})
	}
	var b strings.Builder
	last := 0
	text := func(t tok) string { return src[t.off:t.end] }
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		b.WriteString(html.EscapeString(src[last:t.off]))
		last = t.end
		word := text(t)
		switch {
		case t.tok == token.COMMENT:
			b.WriteString(`<span class="c">` + html.EscapeString(word) + `</span>`)
		case t.tok == token.STRING || t.tok == token.CHAR:
			b.WriteString(`<span class="s">` + html.EscapeString(word) + `</span>`)
		case t.tok == token.INT || t.tok == token.FLOAT || t.tok == token.IMAG:
			b.WriteString(`<span class="n">` + word + `</span>`)
		case t.tok.IsKeyword():
			b.WriteString(`<span class="k">` + word + `</span>`)
		case t.tok == token.IDENT:
			prevDot := i > 0 && toks[i-1].tok == token.PERIOD
			if path, ok := imports[word]; ok && !prevDot && i+2 < len(toks) && toks[i+1].tok == token.PERIOD && toks[i+2].tok == token.IDENT {
				// pkg.Name, and pkg.Type.Method when the site has it.
				sel := text(toks[i+2])
				name, used := sel, 2
				if i+4 < len(toks) && toks[i+3].tok == token.PERIOD && toks[i+4].tok == token.IDENT {
					if u := s.urlFor(m, path, sel+"."+text(toks[i+4])); u != "" && strings.Contains(path, repoPath) {
						name, used = sel+"."+text(toks[i+4]), 4
					}
				}
				b.WriteString(`<span class="p">` + word + `</span>.`)
				if u := s.urlFor(m, path, name); u != "" {
					b.WriteString(`<a href="` + u + `">` + name + `</a>`)
				} else {
					b.WriteString(name)
				}
				last = toks[i+used].end
				i += used
				continue
			}
			if defs != nil && !defs[t.off] && !prevDot && word != self && m != nil {
				if kind, ok := m.Symbols[word]; ok && kind != "method" {
					b.WriteString(`<a href="#` + word + `">` + word + `</a>`)
					continue
				}
			}
			if predeclared[word] && !prevDot {
				b.WriteString(`<span class="t">` + word + `</span>`)
				continue
			}
			b.WriteString(word)
		default:
			b.WriteString(html.EscapeString(word))
		}
	}
	b.WriteString(html.EscapeString(src[last:]))
	return b.String()
}

// decl is a declaration as gofmt prints it, its comments included.
func (m *module) decl(n ast.Node) string {
	var buf bytes.Buffer
	cfg := printer.Config{Mode: printer.UseSpaces | printer.TabIndent, Tabwidth: 8}
	if err := cfg.Fprint(&buf, m.Fset, &printer.CommentedNode{Node: n, Comments: m.Comments}); err != nil {
		return err.Error()
	}
	return buf.String()
}

// program is an example as a program of its own, or its body when it cannot
// stand alone; and the imports it names.
func (m *module) program(play *ast.File, code ast.Node, comments []*ast.CommentGroup) (string, map[string]string) {
	imports := map[string]string{}
	var buf bytes.Buffer
	if play != nil {
		for _, d := range play.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.IMPORT {
				for _, sp := range g.Specs {
					im := sp.(*ast.ImportSpec)
					p := strings.Trim(im.Path.Value, `"`)
					imports[importName(im, p)] = p
				}
			}
		}
		if err := format.Node(&buf, m.Fset, play); err == nil {
			return buf.String(), imports
		}
		buf.Reset()
	}
	for k, v := range m.Imports {
		imports[k] = v
	}
	imports[m.Name] = m.Path
	if err := format.Node(&buf, m.Fset, &printer.CommentedNode{Node: code, Comments: comments}); err != nil {
		return err.Error(), imports
	}
	src := buf.String()
	// A body is { ... }: shown without its braces, one indent less.
	if strings.HasPrefix(src, "{") && strings.HasSuffix(src, "}") {
		src = strings.TrimSuffix(strings.TrimPrefix(src, "{"), "}")
		var lines []string
		for _, l := range strings.Split(strings.Trim(src, "\n"), "\n") {
			lines = append(lines, strings.TrimPrefix(l, "\t"))
		}
		src = strings.Join(lines, "\n") + "\n"
	}
	return src, imports
}

// docHTML renders a doc comment, with the names in its text linked: m's own
// (Name, Type.Method) and other modules' and packages' (pkg.Name).
func (s *site) docHTML(m *module, text, self string) string {
	p := m.Pkg.Printer()
	p.HeadingLevel = 4
	p.DocLinkURL = func(l *comment.DocLink) string {
		name := l.Name
		if l.Recv != "" {
			name = l.Recv + "." + l.Name
		}
		if l.ImportPath == "" {
			return "#" + name
		}
		return s.urlFor(m, l.ImportPath, name)
	}
	out := string(p.HTML(m.Pkg.Parser().Parse(text)))
	return s.linkText(m, out, self)
}

var (
	tagRe  = regexp.MustCompile(`<[^>]*>`)
	nameRe = regexp.MustCompile(`\b(?:([a-z][a-z0-9]*)\.)?([A-Z][A-Za-z0-9_]*)(?:\.([A-Z][A-Za-z0-9_]*))?\b`)
)

// linkText links names in the text of rendered HTML - not inside a tag, a
// link or preformatted code.
func (s *site) linkText(m *module, h, self string) string {
	var b strings.Builder
	depth := 0 // inside <a> or <pre>
	last := 0
	for _, loc := range tagRe.FindAllStringIndex(h, -1) {
		seg := h[last:loc[0]]
		if depth == 0 {
			seg = s.linkNames(m, seg, self)
		}
		b.WriteString(seg)
		tag := h[loc[0]:loc[1]]
		switch {
		case strings.HasPrefix(tag, "<a ") || strings.HasPrefix(tag, "<pre"):
			depth++
		case tag == "</a>" || tag == "</pre>":
			depth--
		}
		b.WriteString(tag)
		last = loc[1]
	}
	seg := h[last:]
	if depth == 0 {
		seg = s.linkNames(m, seg, self)
	}
	b.WriteString(seg)
	return b.String()
}

func (s *site) linkNames(m *module, text, self string) string {
	return nameRe.ReplaceAllStringFunc(text, func(match string) string {
		g := nameRe.FindStringSubmatch(match)
		pkg, name, sub := g[1], g[2], g[3]
		link := func(u, label string) string { return `<a href="` + u + `">` + label + `</a>` }
		if pkg != "" {
			path := ""
			if _, ok := s.byName[pkg]; ok {
				path = repoPath + "/" + pkg
			} else if p, ok := m.Imports[pkg]; ok {
				path = p
			} else if p, ok := stdNames[pkg]; ok {
				path = p
			}
			if path == "" {
				return match
			}
			if sub != "" {
				if u := s.urlFor(m, path, name+"."+sub); u != "" && strings.HasPrefix(path, repoPath) {
					return link(u, match)
				}
				if u := s.urlFor(m, path, name); u != "" {
					return link(u, pkg+"."+name) + "." + sub
				}
				return match
			}
			if u := s.urlFor(m, path, name); u != "" {
				return link(u, match)
			}
			return match
		}
		if sub != "" {
			if _, ok := m.Symbols[name+"."+sub]; ok && name+"."+sub != self {
				return link("#"+name+"."+sub, match)
			}
		}
		if _, ok := m.Symbols[name]; ok && name != self {
			if sub != "" {
				return link("#"+name, name) + "." + sub
			}
			return link("#"+name, name)
		}
		return match
	})
}

// stdNames are standard packages a doc comment may name without the module
// importing them.
var stdNames = map[string]string{
	"errors": "errors", "netip": "net/netip", "net": "net", "time": "time", "context": "context",
	"syscall": "syscall", "tls": "crypto/tls", "x509": "crypto/x509", "crypto": "crypto",
	"http": "net/http", "os": "os", "io": "io", "slog": "log/slog", "fs": "io/fs",
}
