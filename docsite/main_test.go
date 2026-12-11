package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestSite builds the site from this checkout and checks it: every module is
// in it, every exported name has an example, and every link inside the site
// leads to something.
func TestSite(t *testing.T) {
	var shown []string
	var mods []*module
	byName := map[string]*module{}
	for _, g := range groups {
		for _, name := range g.Modules {
			m, err := load("..", name)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range withoutExamples(m.Pkg) {
				t.Errorf("no example: %s.%s", name, s)
			}
			m.Group = g.Title
			mods = append(mods, m)
			byName[name] = m
			shown = append(shown, name)
		}
	}

	mods2, _ := filepath.Glob("../*/go.mod")
	for _, f := range mods2 {
		name := filepath.Base(filepath.Dir(f))
		if name != "examples" && name != "docsite" && !slices.Contains(shown, name) {
			t.Errorf("module %s is not in the site's groups", name)
		}
	}

	out := t.TempDir()
	if err := (&site{mods: mods, byName: byName}).write(out); err != nil {
		t.Fatal(err)
	}

	ids := map[string]map[string]bool{} // page -> ids
	pages := map[string]string{}
	idRe := regexp.MustCompile(`id="([^"]+)"`)
	for _, page := range append([]string{"index.html"}, func() (p []string) {
		for _, m := range mods {
			p = append(p, m.Name+"/index.html")
		}
		return
	}()...) {
		b, err := os.ReadFile(filepath.Join(out, page))
		if err != nil {
			t.Fatal(err)
		}
		pages[page] = string(b)
		ids[page] = map[string]bool{}
		for _, m := range idRe.FindAllStringSubmatch(string(b), -1) {
			ids[page][m[1]] = true
		}
	}

	hrefRe := regexp.MustCompile(`href="([^"]*)"`)
	checked := 0
	for page, html := range pages {
		for _, m := range hrefRe.FindAllStringSubmatch(html, -1) {
			href := m[1]
			if strings.HasPrefix(href, "https://") || strings.HasPrefix(href, "http://") {
				continue
			}
			target, frag, _ := strings.Cut(href, "#")
			dest := page
			if target != "" {
				dest = filepath.ToSlash(filepath.Join(filepath.Dir(page), target))
				if strings.HasSuffix(target, "/") || filepath.Ext(dest) == "" {
					dest = filepath.ToSlash(filepath.Join(dest, "index.html"))
				}
			}
			if _, ok := pages[dest]; !ok {
				if _, err := os.Stat(filepath.Join(out, dest)); err != nil {
					t.Errorf("%s: link %q leads nowhere", page, href)
				}
				continue
			}
			checked++
			if frag != "" && !ids[dest][frag] {
				t.Errorf("%s: link %q: no id %q on %s", page, href, frag, dest)
			}
		}
	}
	t.Logf("%d pages, %d links inside the site checked", len(pages), checked)
}
