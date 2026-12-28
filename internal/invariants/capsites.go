package invariants

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Cap discovery (C0, ADR 118): a bound that cuts what a surface reports must
// be seeded in caps.yaml, where C1 and C2 check it, or say in caps_exempt.yaml
// why it needs no seeding. DiscoverCapSites finds the bounds by their shape,
// so a new one cannot arrive unseen: a constant named *Limit, *Max or *Cap, a
// LIMIT ? query read with a +1 probe for "is there more", and a [:n] cut
// after a len check.

//go:embed caps_exempt.yaml
var capsExemptYAML []byte

// Cap site kinds.
const (
	CapSiteConst = "const"
	CapSiteProbe = "probe"
	CapSiteSlice = "slice"
)

// CapSite is one bound DiscoverCapSites found. Key is how both catalogues
// name it: "<file> const <name>", "<file> probe <func>" or
// "<file> slice <func> <expr>[:<n>]".
type CapSite struct {
	File, Kind, Name string
}

// Key is the catalogue key.
func (s CapSite) Key() string { return s.File + " " + s.Kind + " " + s.Name }

// CapExemption says why a discovered bound is not seeded.
type CapExemption struct {
	Reason string `yaml:"reason"`
	// Proposed marks an entry the heuristic wrote and no reviewer has
	// confirmed yet.
	Proposed bool `yaml:"proposed,omitempty"`
}

// CapsExempt is caps_exempt.yaml: reasons by name, and each site's.
type CapsExempt struct {
	Version int                     `yaml:"version"`
	Reasons map[string]string       `yaml:"reasons"`
	Sites   map[string]CapExemption `yaml:"sites"`
}

// LoadCapsExempt decodes caps_exempt.yaml, refusing unknown fields.
func LoadCapsExempt() (CapsExempt, error) {
	var c CapsExempt
	dec := yaml.NewDecoder(bytes.NewReader(capsExemptYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return CapsExempt{}, fmt.Errorf("LoadCapsExempt: %w", err)
	}
	return c, nil
}

var (
	capConstName = regexp.MustCompile(`(Limit|Max|Cap)$`)
	limitParam   = regexp.MustCompile(`(?i)\bLIMIT\s+\?`)
	generatedGo  = regexp.MustCompile(`(?m)^// Code generated .* DO NOT EDIT\.$`)
)

// DiscoverCapSites walks cmd, internal and pkg under root for bounds, test
// and generated files left out.
func DiscoverCapSites(root string) ([]CapSite, error) {
	var sites []CapSite
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		pkgs := map[string][]*ast.File{}
		names := map[*ast.File]string{}
		srcs := map[*ast.File][]byte{}
		fset := token.NewFileSet()
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if generatedGo.Match(src) {
				return nil
			}
			f, err := parser.ParseFile(fset, path, src, 0)
			if err != nil {
				return fmt.Errorf("DiscoverCapSites: %w", err)
			}
			rel, _ := filepath.Rel(root, path)
			names[f], srcs[f] = filepath.ToSlash(rel), src
			pkgs[filepath.Dir(path)] = append(pkgs[filepath.Dir(path)], f)
			return nil
		})
		if err != nil {
			return nil, err
		}
		for _, files := range pkgs {
			limited := limitConsts(files)
			for _, f := range files {
				sites = append(sites, fileCapSites(fset, srcs[f], names[f], f, limited)...)
			}
		}
	}
	slices.SortFunc(sites, func(a, b CapSite) int { return strings.Compare(a.Key(), b.Key()) })
	return slices.CompactFunc(sites, func(a, b CapSite) bool { return a.Key() == b.Key() }), nil
}

// limitConsts are a package's string constants whose value holds LIMIT ?.
func limitConsts(files []*ast.File) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i < len(vs.Values) && limitParam.MatchString(stringValue(vs.Values[i])) {
						out[name.Name] = true
					}
				}
			}
		}
	}
	return out
}

// stringValue is the text of the string literals in an expression, joined:
// enough to see a LIMIT ? in a constant built by concatenation.
func stringValue(e ast.Expr) string {
	var b strings.Builder
	ast.Inspect(e, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			b.WriteString(lit.Value)
		}
		return true
	})
	return b.String()
}

func fileCapSites(fset *token.FileSet, src []byte, file string, f *ast.File, limited map[string]bool) []CapSite {
	var out []CapSite
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			out = append(out, constSites(file, d)...)
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				name = recvName(d.Recv.List[0].Type) + "." + name
			}
			ast.Inspect(d.Body, func(n ast.Node) bool {
				if gd, ok := n.(*ast.GenDecl); ok {
					out = append(out, constSites(file, gd)...)
				}
				return true
			})
			if probes(d.Body, limited) {
				out = append(out, CapSite{File: file, Kind: CapSiteProbe, Name: name})
			}
			for _, cut := range lenCuts(fset, src, d.Body) {
				out = append(out, CapSite{File: file, Kind: CapSiteSlice, Name: name + " " + cut})
			}
		}
	}
	return out
}

func constSites(file string, d *ast.GenDecl) []CapSite {
	if d.Tok != token.CONST {
		return nil
	}
	var out []CapSite
	for _, spec := range d.Specs {
		for _, name := range spec.(*ast.ValueSpec).Names {
			if capConstName.MatchString(name.Name) {
				out = append(out, CapSite{File: file, Kind: CapSiteConst, Name: name.Name})
			}
		}
	}
	return out
}

func recvName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return recvName(t.X)
	}
	return "?"
}

// probes reports whether a function reads a LIMIT ? query and passes some
// n+1 as an argument: it asks for one row past the page to learn whether
// there is more.
func probes(body *ast.BlockStmt, limited map[string]bool) bool {
	query, plusOne := false, false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			query = query || limited[x.Name]
		case *ast.BasicLit:
			query = query || (x.Kind == token.STRING && limitParam.MatchString(x.Value))
		case *ast.CallExpr:
			for _, arg := range x.Args {
				if be, ok := ast.Unparen(arg).(*ast.BinaryExpr); ok && be.Op == token.ADD {
					if lit, ok := be.Y.(*ast.BasicLit); ok && lit.Kind == token.INT && lit.Value == "1" {
						plusOne = true
					}
				}
			}
		}
		return true
	})
	return query && plusOne
}

// lenCuts finds e[:n] inside an if whose condition is len(e) > n or
// len(e) >= n: a list cut at a bound once it is longer.
func lenCuts(fset *token.FileSet, src []byte, body *ast.BlockStmt) []string {
	var out []string
	ast.Inspect(body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		cond, ok := ast.Unparen(ifs.Cond).(*ast.BinaryExpr)
		if !ok || (cond.Op != token.GTR && cond.Op != token.GEQ) {
			return true
		}
		call, ok := cond.X.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		if fn, ok := call.Fun.(*ast.Ident); !ok || fn.Name != "len" {
			return true
		}
		list, bound := exprText(fset, src, call.Args[0]), exprText(fset, src, cond.Y)
		ast.Inspect(ifs.Body, func(m ast.Node) bool {
			se, ok := m.(*ast.SliceExpr)
			if ok && se.Low == nil && se.High != nil && exprText(fset, src, se.X) == list && exprText(fset, src, se.High) == bound {
				out = append(out, list+"[:"+bound+"]")
			}
			return true
		})
		return true
	})
	return out
}

func exprText(fset *token.FileSet, src []byte, e ast.Expr) string {
	start, end := fset.Position(e.Pos()).Offset, fset.Position(e.End()).Offset
	if start < 0 || end > len(src) || start > end {
		return ""
	}
	return strings.Join(strings.Fields(string(src[start:end])), "")
}
