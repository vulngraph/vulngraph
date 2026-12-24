package asset

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// emittedAssetTypes returns every asset type a producer writes as a literal,
// with a file that writes it: the Type of each asset.Asset composite literal
// in the non-test sources under internal/ (collectors, scanners, correlators
// and this package), and the string a call passes to a helper that sets Type
// from one of its parameters (visibilityAsset(id, "github_org", ...)).
//
// Blind spot: a type computed at run time, read from a map, or passed through
// more than one level of helpers is not seen. Such a type still falls to
// KindResource in KindOf, and kindCond selects resources as every type the
// other kinds do not list, so it is shown, among resources.
func emittedAssetTypes(t *testing.T) map[string][]string {
	t.Helper()
	root := "../.."
	type file struct {
		rel string
		f   *ast.File
	}
	var files []file
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == "testutil" {
			return filepath.SkipDir // synthetic graphs, not producers
		}
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		files = append(files, file{rel, f})
		return nil
	})
	require.NoError(t, err)

	// typeOf returns an asset literal's Type value, nil when it sets none.
	typeOf := func(lit *ast.CompositeLit, inAsset bool) ast.Expr {
		if !isAssetLit(lit.Type, inAsset) {
			return nil
		}
		for _, e := range lit.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Type" {
					return kv.Value
				}
			}
		}
		return nil
	}
	// helpers maps a function name to the index of the parameter it sets an
	// asset's Type from.
	helpers := map[string]int{}
	for _, fl := range files {
		inAsset := fl.f.Name.Name == "asset"
		for _, d := range fl.f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			params := map[string]int{}
			i := 0
			for _, field := range fn.Type.Params.List {
				for _, name := range field.Names {
					params[name.Name] = i
					i++
				}
				if len(field.Names) == 0 {
					i++
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if lit, ok := n.(*ast.CompositeLit); ok {
					if id, ok := typeOf(lit, inAsset).(*ast.Ident); ok {
						if idx, ok := params[id.Name]; ok {
							helpers[fn.Name.Name] = idx
						}
					}
				}
				return true
			})
		}
	}
	out := map[string][]string{}
	add := func(e ast.Expr, rel string) {
		if s, ok := e.(*ast.BasicLit); ok && s.Kind == token.STRING {
			v, _ := strconv.Unquote(s.Value)
			out[v] = append(out[v], rel)
		}
	}
	for _, fl := range files {
		inAsset := fl.f.Name.Name == "asset"
		ast.Inspect(fl.f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if v := typeOf(x, inAsset); v != nil {
					add(v, fl.rel)
				}
			case *ast.CallExpr:
				name := ""
				switch fn := x.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				if idx, ok := helpers[name]; ok && idx < len(x.Args) {
					add(x.Args[idx], fl.rel)
				}
			}
			return true
		})
	}
	return out
}

func isAssetLit(typ ast.Expr, inAsset bool) bool {
	switch x := typ.(type) {
	case *ast.SelectorExpr:
		pkg, ok := x.X.(*ast.Ident)
		return ok && pkg.Name == "asset" && x.Sel.Name == "Asset"
	case *ast.Ident:
		return inAsset && x.Name == "Asset"
	}
	return false
}

// TestEveryEmittedTypeHasAKind is the guard behind the kind tabs: every type a
// producer writes is listed under a kind on purpose. Without it a new
// identity or code type lands among Cloud & infrastructure, KindOf's
// fall-through, and the Riskiest view leads with it.
func TestEveryEmittedTypeHasAKind(t *testing.T) {
	listed := map[string]Kind{}
	for _, k := range Kinds {
		for _, typ := range KindTypes[k] {
			prev, dup := listed[typ]
			require.False(t, dup, "%s is listed under both %s and %s", typ, prev, k)
			listed[typ] = k
		}
	}
	var missing []string
	for typ, files := range emittedAssetTypes(t) {
		if _, ok := listed[typ]; ok || slices.Contains(NonInventoryTypes, typ) {
			continue
		}
		missing = append(missing, typ+" ("+files[0]+")")
	}
	sort.Strings(missing)
	require.Empty(t, missing, "asset types written by a producer with no kind: list each under KindTypes")
	require.Contains(t, emittedAssetTypes(t), "ec2_instance", "the scan must see the collectors")
}
