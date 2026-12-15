package aws

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// paginationTokenFields are the continuation fields hand-rolled loops compare.
var paginationTokenFields = map[string]bool{
	"NextToken":         true,
	"NextMarker":        true,
	"Marker":            true,
	"NextPageToken":     true,
	"ContinuationToken": true,
}

// TestNoNilComparedPaginationToken fails when a collector compares a
// continuation token to nil. Some servers (LocalStack's ssm.ListDocuments)
// end a listing with "" rather than nil, so a nil comparison reads the last
// page as "more" and loops forever. Use lastPage.
func TestNoNilComparedPaginationToken(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)

	fset := token.NewFileSet()
	var offenders []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		require.NoError(t, err)
		file, err := parser.ParseFile(fset, path, src, 0)
		require.NoError(t, err)
		ast.Inspect(file, func(n ast.Node) bool {
			bin, ok := n.(*ast.BinaryExpr)
			if !ok || (bin.Op != token.EQL && bin.Op != token.NEQ) {
				return true
			}
			if tokenFieldComparedToNil(bin.X, bin.Y) || tokenFieldComparedToNil(bin.Y, bin.X) {
				offenders = append(offenders, fset.Position(bin.Pos()).String())
			}
			return true
		})
	}
	require.Empty(t, offenders, "compare pagination tokens with lastPage, not nil")
}

func tokenFieldComparedToNil(field, other ast.Expr) bool {
	sel, ok := field.(*ast.SelectorExpr)
	if !ok || !paginationTokenFields[sel.Sel.Name] {
		return false
	}
	id, ok := other.(*ast.Ident)
	return ok && id.Name == "nil"
}
