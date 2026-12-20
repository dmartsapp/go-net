package main

import (
	"fmt"
	"go/ast"
	"go/doc"
	"html"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type site struct {
	mods   []*module
	byName map[string]*module
}

func (s *site) write(out string) error {
	if err := os.MkdirAll(filepath.Join(out, "assets"), 0o755); err != nil { //nolint:gosec // G301: a public web site: everyone reads it
		return err
	}
	err := fs.WalkDir(assets, "assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := assets.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(out, p), b, 0o644) //nolint:gosec // G306: a public web site: everyone reads it
	})
	if err != nil {
		return err
	}
	files := map[string]string{"index.html": s.home(), ".nojekyll": ""}
	for _, m := range s.mods {
		files[path.Join(m.Name, "index.html")] = s.modulePage(m)
	}
	idx, err := s.searchIndex()
	if err != nil {
		return err
	}
	files["search.json"] = string(idx)
	for name, body := range files {
		p := filepath.Join(out, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // G301: a public web site: everyone reads it
			return err
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // G306: a public web site: everyone reads it
			return err
		}
	}
	return nil
}

// shell is a page: up is the way to the site's root ("" or "../").
func (s *site) shell(title, up, current, toc, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<meta name="description" content="go-net: networking for Go programs - checks without root, and Linux's kernel networking.">
<link rel="stylesheet" href="%sassets/style.css">
<link rel="icon" href="%sassets/icon.svg" type="image/svg+xml">
<script>document.documentElement.dataset.theme = localStorage.getItem("theme") || "";</script>
<script src="%sassets/app.js" defer data-root="%s"></script>
</head>
<body>
<header class="top">
  <button class="menu" aria-label="Menu" aria-controls="side">&#9776;</button>
  <a class="brand" href="%sindex.html"><span class="mark">go</span>-net</a>
  <div class="search">
    <input id="q" type="search" placeholder="Search functions, types, modules  ( / )" autocomplete="off" spellcheck="false" aria-label="Search">
    <ul id="results" role="listbox" hidden></ul>
  </div>
  <button class="theme" aria-label="Light or dark">&#9680;</button>
  <a class="gh" href="%s">GitHub</a>
</header>
<div class="layout">
<nav class="side" id="side">
`, html.EscapeString(title), up, up, up, up, up, repoURL)
	for _, g := range groups {
		fmt.Fprintf(&b, "<div class=\"group\">%s</div>\n<ul>\n", html.EscapeString(g.Title))
		for _, name := range g.Modules {
			cls := ""
			if name == current {
				cls = ` class="here"`
			}
			fmt.Fprintf(&b, "<li><a%s href=\"%s%s/\">%s</a></li>\n", cls, up, name, name)
		}
		b.WriteString("</ul>\n")
	}
	b.WriteString(toc)
	fmt.Fprintf(&b, `</nav>
<main>
%s
<footer>go-net is MIT licensed. Built from the doc comments and examples in <a href="%s">the repository</a>; every example compiles in its module's tests. <a href="https://github.com/dmartsapp/shint/wiki/Help-wanted">Help wanted</a>: machines, hardware and funding.</footer>
</main>
</div>
</body>
</html>
`, body, repoURL)
	return b.String()
}

func (s *site) home() string {
	var b strings.Builder
	b.WriteString(`<section class="hero">
<h1>go-net</h1>
<p class="lede">Networking for Go programs: checks that work without root wherever the system allows it, and, on Linux, the kernel plumbing a load balancer or a tunnel is built from. Each directory is a Go module of its own - import only the one you need.</p>
<p class="rule"><b>Root is in the name.</b> A function that needs root ends in <code>AsRoot</code>, and only those do. <b>Only what is needed.</b> A function asks for what it cannot work out; the rest are options with defaults.</p>
</section>
`)
	for _, g := range groups {
		fmt.Fprintf(&b, "<h2>%s</h2>\n<div class=\"cards\">\n", html.EscapeString(g.Title))
		for _, name := range g.Modules {
			m := s.byName[name]
			fmt.Fprintf(&b, `<a class="card" href="%s/"><span class="name">%s</span><span class="ver">%s</span><span class="syn">%s</span></a>`+"\n",
				name, name, html.EscapeString(m.Version), html.EscapeString(m.Synopsis))
		}
		b.WriteString("</div>\n")
	}
	b.WriteString(`<h2>Install</h2>
<pre class="sh"><code>go get github.com/dmartsapp/go-net/ping@latest   # or any module by its name</code></pre>
<p>Go 1.27.5 or newer. The modules are at v0.x: ready to use, with an API that may still change until v1.0.0.</p>
<h2>Help wanted</h2>
<p>go-net builds for AIX, Solaris, illumos, the BSDs and Android with every change, but runs its tests only on Linux, macOS and Windows, and some of it needs hardware the project does not have: Fibre Channel HBAs and SAN storage, SAS with two paths and NVMe over FC or RDMA for <a href="multipath/">multipath</a>, and NICs and a switch with LACP for bonds. You can help without writing code: lend access to a machine, lend or give hardware, or fund it with <a href="https://github.com/sponsors/dmartsapp">GitHub Sponsors</a> or <a href="https://www.paypal.com/paypalme/farhanssiddique">PayPal</a>. The details are on <a href="https://github.com/dmartsapp/shint/wiki/Help-wanted">Help wanted</a> in the wiki of shint, which is built on go-net. Write to farhansabbir@dmarts.app, and never post access details in an issue.</p>
`)
	return s.shell("go-net: networking for Go", "", "", "", b.String())
}

func sourceURL(m *module, n ast.Node) string {
	p := m.Fset.Position(n.Pos())
	return fmt.Sprintf("%s/blob/main/%s/%s#L%d", repoURL, m.Name, filepath.Base(p.Filename), p.Line)
}

func (s *site) modulePage(m *module) string {
	var b, toc strings.Builder
	p := m.Pkg
	toc.WriteString("<div class=\"group\">On this page</div>\n<ul class=\"toc\">\n<li><a href=\"#pkg-overview\">Overview</a></li>\n<li><a href=\"#pkg-index\">Index</a></li>\n")
	if len(p.Consts) > 0 {
		toc.WriteString("<li><a href=\"#pkg-constants\">Constants</a></li>\n")
	}
	if len(p.Vars) > 0 {
		toc.WriteString("<li><a href=\"#pkg-variables\">Variables</a></li>\n")
	}
	for _, f := range p.Funcs {
		fmt.Fprintf(&toc, "<li><a class=\"f\" href=\"#%s\">%s</a></li>\n", f.Name, f.Name)
	}
	for _, t := range p.Types {
		fmt.Fprintf(&toc, "<li><a class=\"t\" href=\"#%s\">%s</a></li>\n", t.Name, t.Name)
	}
	toc.WriteString("</ul>\n")

	ver := ""
	if m.Version != "" {
		ver = `<span class="ver">` + html.EscapeString(m.Version) + `</span>`
	}
	fmt.Fprintf(&b, `<h1><span class="k">package</span> %s %s</h1>
<div class="install">
<code>import "%s"</code>
<pre class="sh"><code>go get %s@latest</code></pre>
<a href="%s/tree/main/%s">source</a> · <a href="https://pkg.go.dev/%s">pkg.go.dev</a>
</div>
<section id="pkg-overview">
<h2>Overview</h2>
<div class="doc">%s</div>
%s
</section>
`, m.Name, ver, m.Path, m.Path, repoURL, m.Name, m.Path, s.docHTML(m, p.Doc, ""), s.examples(m, p.Examples, "pkg"))

	// Index.
	b.WriteString("<section id=\"pkg-index\">\n<h2>Index</h2>\n<ul class=\"index\">\n")
	if len(p.Consts) > 0 {
		b.WriteString("<li><a href=\"#pkg-constants\">Constants</a></li>\n")
	}
	if len(p.Vars) > 0 {
		b.WriteString("<li><a href=\"#pkg-variables\">Variables</a></li>\n")
	}
	for _, f := range p.Funcs {
		fmt.Fprintf(&b, "<li><a href=\"#%s\">%s</a></li>\n", f.Name, s.code(oneLine(m, f.Decl), nil, nil, ""))
	}
	for _, t := range p.Types {
		fmt.Fprintf(&b, "<li><a href=\"#%s\"><span class=\"k\">type</span> %s</a>\n", t.Name, t.Name)
		if len(t.Funcs)+len(t.Methods) > 0 {
			b.WriteString("<ul>\n")
			for _, f := range t.Funcs {
				fmt.Fprintf(&b, "<li><a href=\"#%s\">%s</a></li>\n", f.Name, s.code(oneLine(m, f.Decl), nil, nil, ""))
			}
			for _, f := range t.Methods {
				fmt.Fprintf(&b, "<li><a href=\"#%s.%s\">%s</a></li>\n", t.Name, f.Name, s.code(oneLine(m, f.Decl), nil, nil, ""))
			}
			b.WriteString("</ul>\n")
		}
		b.WriteString("</li>\n")
	}
	b.WriteString("</ul>\n</section>\n")

	if len(p.Consts) > 0 {
		b.WriteString("<section id=\"pkg-constants\">\n<h2>Constants</h2>\n")
		for _, v := range p.Consts {
			b.WriteString(s.value(m, v))
		}
		b.WriteString("</section>\n")
	}
	if len(p.Vars) > 0 {
		b.WriteString("<section id=\"pkg-variables\">\n<h2>Variables</h2>\n")
		for _, v := range p.Vars {
			b.WriteString(s.value(m, v))
		}
		b.WriteString("</section>\n")
	}
	if len(p.Funcs) > 0 {
		b.WriteString("<section id=\"pkg-functions\">\n<h2>Functions</h2>\n")
		for _, f := range p.Funcs {
			b.WriteString(s.function(m, f, ""))
		}
		b.WriteString("</section>\n")
	}
	if len(p.Types) > 0 {
		b.WriteString("<section id=\"pkg-types\">\n<h2>Types</h2>\n")
		for _, t := range p.Types {
			fmt.Fprintf(&b, `<article class="sym type" id="%s">%s
<h3><a class="anchor" href="#%s"><span class="k">type</span> %s</a><a class="src" href="%s">source</a></h3>
<pre class="sig"><code>%s</code></pre>
<div class="doc">%s</div>
%s
`, t.Name, fieldIDs(t.Decl, t.Name), t.Name, t.Name, sourceURL(m, t.Decl), s.declCode(m.decl(t.Decl), m, t.Name), s.docHTML(m, t.Doc, t.Name), s.examples(m, t.Examples, t.Name))
			for _, v := range append(t.Consts, t.Vars...) {
				b.WriteString(s.value(m, v))
			}
			for _, f := range t.Funcs {
				b.WriteString(s.function(m, f, ""))
			}
			for _, f := range t.Methods {
				b.WriteString(s.function(m, f, t.Name))
			}
			b.WriteString("</article>\n")
		}
		b.WriteString("</section>\n")
	}
	return s.shell(m.Name+" - go-net", "../", m.Name, toc.String(), b.String())
}

// fieldIDs are anchors for a struct's exported fields and an interface's
// methods, as Type.Field, so doc links like [Request.Flags] land on the type.
func fieldIDs(d *ast.GenDecl, name string) string {
	var b strings.Builder
	for _, sp := range d.Specs {
		ts, ok := sp.(*ast.TypeSpec)
		if !ok || ts.Name.Name != name {
			continue
		}
		var list *ast.FieldList
		switch t := ts.Type.(type) {
		case *ast.StructType:
			list = t.Fields
		case *ast.InterfaceType:
			list = t.Methods
		}
		if list == nil {
			continue
		}
		for _, f := range list.List {
			for _, n := range f.Names {
				if n.IsExported() {
					fmt.Fprintf(&b, `<span id="%s.%s"></span>`, name, n.Name)
				}
			}
		}
	}
	return b.String()
}

// oneLine is a function's signature on one line, for the index.
func oneLine(m *module, d *ast.FuncDecl) string {
	c := *d
	c.Doc, c.Body = nil, nil
	return strings.Join(strings.Fields(m.decl(&c)), " ")
}

func (s *site) value(m *module, v *doc.Value) string {
	id := ""
	if len(v.Names) > 0 {
		id = v.Names[0]
	}
	var ids strings.Builder
	for _, n := range v.Names[1:] {
		fmt.Fprintf(&ids, `<span id="%s"></span>`, n)
	}
	return fmt.Sprintf(`<div class="value" id="%s">%s
<pre class="sig"><code>%s</code></pre><a class="src" href="%s">source</a>
<div class="doc">%s</div>
</div>
`, id, ids.String(), s.declCode(m.decl(v.Decl), m, ""), sourceURL(m, v.Decl), s.docHTML(m, v.Doc, ""))
}

func (s *site) function(m *module, f *doc.Func, recv string) string {
	id, title := f.Name, f.Name
	if recv != "" {
		id = recv + "." + f.Name
		title = "(" + recv + ") " + f.Name
	}
	c := *f.Decl
	c.Doc, c.Body = nil, nil
	return fmt.Sprintf(`<article class="sym" id="%s">
<h3><a class="anchor" href="#%s"><span class="k">func</span> %s</a><a class="src" href="%s">source</a></h3>
<pre class="sig"><code>%s</code></pre>
<div class="doc">%s</div>
%s
</article>
`, id, id, html.EscapeString(title), sourceURL(m, f.Decl), s.declCode(m.decl(&c), m, ""), s.docHTML(m, f.Doc, id), s.examples(m, f.Examples, id))
}

func (s *site) examples(m *module, exs []*doc.Example, base string) string {
	var b strings.Builder
	for _, ex := range exs {
		label := "Example"
		id := "example-" + base
		if ex.Suffix != "" {
			label += " (" + strings.ReplaceAll(ex.Suffix, "_", " ") + ")"
			id += "-" + ex.Suffix
		}
		src, imports := m.program(ex.Play, ex.Code, ex.Comments)
		fmt.Fprintf(&b, `<details class="ex" id="%s" open>
<summary>%s</summary>
`, id, html.EscapeString(label))
		if ex.Doc != "" {
			fmt.Fprintf(&b, "<div class=\"doc\">%s</div>\n", s.docHTML(m, ex.Doc, ""))
		}
		fmt.Fprintf(&b, "<div class=\"code\"><button class=\"copy\" type=\"button\">Copy</button><pre><code>%s</code></pre></div>\n", s.code(src, m, imports, ""))
		if ex.Output != "" || ex.EmptyOutput {
			fmt.Fprintf(&b, "<div class=\"outlabel\">Output</div>\n<pre class=\"out\"><code>%s</code></pre>\n", html.EscapeString(ex.Output))
		}
		b.WriteString("</details>\n")
	}
	return b.String()
}
