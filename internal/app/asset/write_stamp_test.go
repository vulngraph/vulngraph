package asset

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// A chunk's synced_at must be taken inside the r.ch.Batch callback, after the
// ClickHouse semaphore is held: a stamp taken before waiting for it can be
// minutes older than the insert, and readers judge "written before the sweep's
// view" by it. The unit test cannot run a batch, so this pins the source shape.
func TestWriteStampIsTakenInsideTheBatchCallback(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "repo.go", nil, 0)
	require.NoError(t, err)

	for _, name := range []string{"UpsertAssets", "UpsertEdges"} {
		var fn *ast.FuncDecl
		for _, d := range file.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && f.Name.Name == name {
				fn = f
			}
		}
		require.NotNil(t, fn, name)

		inBatchCallback := map[*ast.CallExpr]bool{}
		stamps := 0
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Batch" {
				for _, arg := range call.Args {
					if lit, ok := arg.(*ast.FuncLit); ok {
						ast.Inspect(lit.Body, func(m ast.Node) bool {
							if inner, ok := m.(*ast.CallExpr); ok {
								inBatchCallback[inner] = true
							}
							return true
						})
					}
				}
			}
			return true
		})
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch {
			case sel.Sel.Name == "writeStamp":
				stamps++
				require.Truef(t, inBatchCallback[call], "%s takes its write stamp outside the r.ch.Batch callback", name)
			case sel.Sel.Name == "Now":
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" {
					require.Failf(t, "time.Now in a write path", "%s must stamp through writeStamp inside the batch callback", name)
				}
			}
			return true
		})
		require.Equal(t, 1, stamps, name)
	}
}
