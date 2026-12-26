package jobs

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A test that runs syncs and correlates on one River client is a pipeline,
// and a pipeline's SyncWorker must record its changes for the correlate
// coalescer. Since #401, SyncWorker.pending is the only producer of partial
// correlates; a SyncWorker literal without it compiles and syncs, but every
// change it reads is dropped before correlation. TestTrackedProjectFirewallLifecycle
// was left that way: its webhook-driven syncs recorded nothing, the partial it
// waits for was never queued, and its lookup of that job failed on main.
// TestWorkerStructFieldsAreWiredAtConstruction checks the production literal;
// this checks the literals the integration tests build for themselves, which
// the integration build tag keeps out of every Docker-free run.
func TestPipelineTestsWireTheCorrelateCoalescer(t *testing.T) {
	dir, err := os.Getwd()
	require.NoError(t, err)
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	require.NoError(t, err)
	fset := token.NewFileSet()
	pipelines := 0
	for _, path := range paths {
		f, err := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, err)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			syncs, correlates := registeredLiterals(fn.Body, "SyncWorker"), registeredLiterals(fn.Body, "CorrelateWorker")
			if len(syncs) == 0 || len(correlates) == 0 {
				continue
			}
			pipelines++
			for _, lit := range syncs {
				require.Truef(t, literalSets(lit, "pending"),
					"%s: %s registers a SyncWorker next to a CorrelateWorker without pending: its syncs record no "+
						"changes, so no partial correlate ever runs. Set pending: newCorrelatePendingRepo(pool).",
					fset.Position(lit.Pos()), fn.Name.Name)
			}
		}
	}
	require.NotZero(t, pipelines, "found no test registering a SyncWorker and a CorrelateWorker together — the walk is broken")
}

// registeredLiterals returns the composite literals of the named type that
// body registers on a River client (inside a river.AddWorker call, wrapped or
// not); a literal built only to read its Timeout is no pipeline.
func registeredLiterals(body *ast.BlockStmt, name string) []*ast.CompositeLit {
	var out []*ast.CompositeLit
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !isAddWorker(call.Fun) {
			return true
		}
		ast.Inspect(call, func(n ast.Node) bool {
			if cl, ok := n.(*ast.CompositeLit); ok {
				if ident, ok := cl.Type.(*ast.Ident); ok && ident.Name == name {
					out = append(out, cl)
				}
			}
			return true
		})
		return false
	})
	return out
}

func isAddWorker(fun ast.Expr) bool {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "AddWorker" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "river"
}

// literalSets reports whether lit assigns the keyed field.
func literalSets(lit *ast.CompositeLit, field string) bool {
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == field {
				return true
			}
		}
	}
	return false
}
