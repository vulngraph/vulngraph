package asset

import (
	"go/ast"
	"go/constant"
	"go/types"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

// emittedValues is every value a producer gives an asset.Asset's Type or
// Provider, each with a file that writes it, resolved with go/types: string
// literals, constants, typed conversions (asset.Provider(x)), the return
// values of a helper (rdsClusterAssetType), local variables assigned any of
// those, and the arguments of a helper that sets the field from a parameter.
//
// Blind spot: a value read from a map, a struct field or a package-level
// variable is not seen.
type emittedValues struct {
	types, providers map[string][]string
}

var (
	emittedOnce sync.Once
	emitted     emittedValues
	emittedErr  error
)

func loadEmitted(t *testing.T) emittedValues {
	t.Helper()
	emittedOnce.Do(func() { emitted, emittedErr = scanEmitted() })
	require.NoError(t, emittedErr)
	return emitted
}

// funcSite is a function declaration with the package that type-checked it.
type funcSite struct {
	decl *ast.FuncDecl
	pkg  *packages.Package
}

type emitScanner struct {
	funcs map[*types.Func]funcSite
	out   emittedValues
	// helpers: a function setting a field from one of its parameters, keyed
	// by function, to the field and parameter index.
	helpers map[*types.Func]map[string]int
}

func scanEmitted() (emittedValues, error) {
	root, err := filepath.Abs("../..")
	if err != nil {
		return emittedValues{}, err
	}
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo,
		Dir:  filepath.Dir(root),
	}, "./internal/...")
	if err != nil {
		return emittedValues{}, err
	}
	s := &emitScanner{funcs: map[*types.Func]funcSite{}, helpers: map[*types.Func]map[string]int{},
		out: emittedValues{types: map[string][]string{}, providers: map[string][]string{}}}
	for _, p := range pkgs {
		if strings.Contains(p.PkgPath, "/testutil") || p.TypesInfo == nil {
			continue // synthetic graphs, not producers
		}
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
					if obj, ok := p.TypesInfo.Defs[fd.Name].(*types.Func); ok {
						s.funcs[obj] = funcSite{fd, p}
					}
				}
			}
		}
	}
	for _, site := range s.funcs {
		s.scanFunc(site)
	}
	// Helpers found while scanning may be called by other helpers: resolve
	// the call sites until no new helper appears.
	for range 4 {
		before := len(s.helpers)
		for _, site := range s.funcs {
			s.scanCalls(site)
		}
		if len(s.helpers) == before {
			break
		}
	}
	return s.out, nil
}

// isAssetType reports asset.Asset or a pointer to it.
func isAssetType(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Name() == "Asset" && n.Obj().Pkg() != nil && strings.HasSuffix(n.Obj().Pkg().Path(), "internal/app/asset")
}

func (s *emitScanner) record(field, value, file string) {
	m := s.out.types
	if field == "Provider" {
		m = s.out.providers
	}
	m[value] = append(m[value], file)
}

// scanFunc records the Type and Provider values one function writes.
func (s *emitScanner) scanFunc(site funcSite) {
	info := site.pkg.TypesInfo
	write := func(field string, e ast.Expr) {
		for _, v := range s.resolve(e, site, field, 0) {
			s.record(field, v, s.fileOf(site, e))
		}
	}
	ast.Inspect(site.decl.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if tv, ok := info.Types[x]; ok && isAssetType(tv.Type) {
				for _, el := range x.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						if k, ok := kv.Key.(*ast.Ident); ok && (k.Name == "Type" || k.Name == "Provider") {
							write(k.Name, kv.Value)
						}
					}
				}
			}
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				sel, ok := l.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Type" && sel.Sel.Name != "Provider") || i >= len(x.Rhs) {
					continue
				}
				if tv, ok := info.Types[sel.X]; ok && isAssetType(tv.Type) {
					write(sel.Sel.Name, x.Rhs[i])
				}
			}
		}
		return true
	})
}

// scanCalls resolves the arguments of every call to a helper.
func (s *emitScanner) scanCalls(site funcSite) {
	info := site.pkg.TypesInfo
	ast.Inspect(site.decl.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fn := calleeOf(info, call)
		for field, idx := range s.helpers[fn] {
			if idx < len(call.Args) {
				for _, v := range s.resolve(call.Args[idx], site, field, 0) {
					s.record(field, v, s.fileOf(site, call))
				}
			}
		}
		return true
	})
}

func calleeOf(info *types.Info, call *ast.CallExpr) *types.Func {
	var id *ast.Ident
	switch f := call.Fun.(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		id = f.Sel
	}
	if id == nil {
		return nil
	}
	fn, _ := info.Uses[id].(*types.Func)
	return fn
}

func (s *emitScanner) fileOf(site funcSite, n ast.Node) string {
	pos := site.pkg.Fset.Position(n.Pos())
	if rel, err := filepath.Rel(filepath.Dir(pos.Filename), pos.Filename); err == nil {
		return site.pkg.PkgPath + "/" + rel
	}
	return pos.Filename
}

// resolve returns the string values e can take, as far as the rules in
// emittedValues reach. A parameter of the enclosing function makes it a
// helper for field.
func (s *emitScanner) resolve(e ast.Expr, site funcSite, field string, depth int) []string {
	if depth > 4 {
		return nil
	}
	info := site.pkg.TypesInfo
	if tv, ok := info.Types[e]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
		return []string{constant.StringVal(tv.Value)}
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return s.resolve(x.X, site, field, depth)
	case *ast.CallExpr:
		if tv, ok := info.Types[x.Fun]; ok && tv.IsType() && len(x.Args) == 1 {
			return s.resolve(x.Args[0], site, field, depth) // a conversion
		}
		callee, ok := s.funcs[calleeOf(info, x)]
		if !ok {
			return nil
		}
		var out []string
		ast.Inspect(callee.decl.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			if r, ok := n.(*ast.ReturnStmt); ok && len(r.Results) == 1 {
				out = append(out, s.resolve(r.Results[0], callee, field, depth+1)...)
			}
			return true
		})
		return out
	case *ast.Ident:
		obj, ok := info.Uses[x].(*types.Var)
		if !ok {
			return nil
		}
		if idx := paramIndex(site, obj); idx >= 0 {
			fn, _ := info.Defs[site.decl.Name].(*types.Func)
			if s.helpers[fn] == nil {
				s.helpers[fn] = map[string]int{}
			}
			s.helpers[fn][field] = idx
			return nil
		}
		var out []string
		ast.Inspect(site.decl.Body, func(n ast.Node) bool {
			switch a := n.(type) {
			case *ast.AssignStmt:
				if len(a.Lhs) != len(a.Rhs) {
					return true
				}
				for i, l := range a.Lhs {
					if id, ok := l.(*ast.Ident); ok && (info.Defs[id] == obj || info.Uses[id] == obj) {
						out = append(out, s.resolve(a.Rhs[i], site, field, depth+1)...)
					}
				}
			case *ast.ValueSpec:
				for i, id := range a.Names {
					if info.Defs[id] == obj && i < len(a.Values) {
						out = append(out, s.resolve(a.Values[i], site, field, depth+1)...)
					}
				}
			}
			return true
		})
		return out
	}
	return nil
}

func paramIndex(site funcSite, obj *types.Var) int {
	i := 0
	for _, f := range site.decl.Type.Params.List {
		for _, name := range f.Names {
			if site.pkg.TypesInfo.Defs[name] == obj {
				return i
			}
			i++
		}
		if len(f.Names) == 0 {
			i++
		}
	}
	return -1
}
