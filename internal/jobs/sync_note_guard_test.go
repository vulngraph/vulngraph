package jobs

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// The connector's note is the one place an operator reads why a sweep was
// partial. A collector says so in Result.PartialReasons; a sync that records its
// note from the deadline alone would show a connector missing a permission as
// healthy; the same holds for the CIEM organization evidence the sync itself
// reads. This reads sync.go and sync_coverage.go because the call needs a live
// worker to exercise: sync.go records what sweepRecordFor built, and
// sweepRecordFor builds it from syncNote and syncPartialCause.
func TestSyncRecordsTheCollectorsPartialReasons(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "sync.go", nil, 0)
	require.NoError(t, err)

	var recorded int
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if name, ok := call.Fun.(*ast.Ident); !ok || name.Name != "recordSyncNoted" {
			return true
		}
		recorded++
		require.Len(t, call.Args, 8)
		for i, field := range map[int]string{4: "note", 6: "partial", 7: "cause"} {
			sel, ok := call.Args[i].(*ast.SelectorExpr)
			require.True(t, ok, "recordSyncNoted records the sweep record built by sweepRecordFor")
			require.Equal(t, field, sel.Sel.Name)
		}
		return true
	})
	require.Equal(t, 1, recorded, "sync.go records a sync's outcome in one place")

	coverage, err := parser.ParseFile(token.NewFileSet(), "sync_coverage.go", nil, 0)
	require.NoError(t, err)
	var notes, causes int
	ast.Inspect(coverage, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name, ok := call.Fun.(*ast.Ident)
		if !ok {
			return true
		}
		switch name.Name {
		case "syncNote":
			notes++
			require.Len(t, call.Args, 5)
			reasons, ok := call.Args[1].(*ast.SelectorExpr)
			require.True(t, ok)
			require.Equal(t, "PartialReasons", reasons.Sel.Name, "syncNote must be given the collector's reasons")
			ciem, ok := call.Args[2].(*ast.Ident)
			require.True(t, ok)
			require.Equal(t, "ciemUnread", ciem.Name, "a sweep CIEM made partial must say so, or it shows only the generic fallback")
			since, ok := call.Args[3].(*ast.CallExpr)
			require.True(t, ok)
			require.Equal(t, "unreachableSince", since.Fun.(*ast.Ident).Name, "a region unreachable past the window must say since when")
			stuck, ok := call.Args[4].(*ast.CallExpr)
			require.True(t, ok)
			require.Equal(t, "stuckNote", stuck.Fun.(*ast.Ident).Name, "a scope that never fits the budget must say further syncs will not read it")
		case "syncPartialCause":
			causes++
		}
		return true
	})
	require.Equal(t, 1, notes, "the note is built by syncNote, in one place")
	require.Equal(t, 1, causes, "the partial cause is built by syncPartialCause, in one place")
}
