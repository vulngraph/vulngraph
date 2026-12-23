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
// healthy. This reads sync.go because the call needs a live worker to exercise.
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
		require.Len(t, call.Args, 7)
		note, ok := call.Args[4].(*ast.CallExpr)
		require.True(t, ok, "the note passed to recordSyncNoted must be built by syncNote")
		require.Equal(t, "syncNote", note.Fun.(*ast.Ident).Name)
		require.Len(t, note.Args, 2)
		reasons, ok := note.Args[1].(*ast.SelectorExpr)
		require.True(t, ok)
		require.Equal(t, "PartialReasons", reasons.Sel.Name, "syncNote must be given the collector's reasons")
		return true
	})
	require.Equal(t, 1, recorded, "sync.go records a sync's outcome in one place")
}
