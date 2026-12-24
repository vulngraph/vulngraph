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

// emittedAssetTypes returns every asset type a producer writes as a literal:
// the Type of each asset.Asset composite literal in the non-test sources
// under internal/ (collectors, scanners, correlators and this package).
func emittedAssetTypes(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	root := "../.."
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
		inAsset := f.Name.Name == "asset"
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || !isAssetLit(lit.Type, inAsset) {
				return true
			}
			for _, e := range lit.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "Type" {
					continue
				}
				if s, ok := kv.Value.(*ast.BasicLit); ok && s.Kind == token.STRING {
					v, _ := strconv.Unquote(s.Value)
					rel, _ := filepath.Rel(root, path)
					out[v] = append(out[v], rel)
				}
			}
			return true
		})
		return nil
	})
	require.NoError(t, err)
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
