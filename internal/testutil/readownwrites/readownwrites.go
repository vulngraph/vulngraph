// Package readownwrites guards the call sites that must read their own writes
// on a multi-replica ClickHouse.
package readownwrites

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// RequireCalled fails unless the function or method name in file calls
// dbutil.ReadOwnWrites. Repositories hold a concrete *db.CH, so the call site
// is the only thing a unit test can see; deleting it is the natural
// "simplify this" edit and nothing else would notice.
func RequireCalled(t *testing.T, file, name string) {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	require.NoError(t, err)
	for _, d := range parsed.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		found := false
		ast.Inspect(fn, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "ReadOwnWrites" {
				found = true
			}
			return !found
		})
		require.True(t, found, "%s in %s must use dbutil.ReadOwnWrites: it reads rows another connection just wrote", name, file)
		return
	}
	require.Failf(t, "function not found", "%s in %s", name, file)
}
