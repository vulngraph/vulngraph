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

// paginationTokenIdents are the local variables loops keep a continuation
// token in. Fields are matched by suffix instead: any field ending in Token or
// Marker (NextToken, NextRecordsToken, NextPageMarker, ...).
var paginationTokenIdents = map[string]bool{
	"token": true, "next": true, "nextToken": true, "marker": true, "nextMarker": true, "tok": true,
}

// paginationHelperFile defines lastPage and checkTokenAdvanced, which compare
// tokens to nil on purpose.
const paginationHelperFile = "pagination.go"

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
		if strings.HasSuffix(path, "_test.go") || path == paginationHelperFile {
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
	id, ok := other.(*ast.Ident)
	if !ok || id.Name != "nil" {
		return false
	}
	switch x := field.(type) {
	case *ast.SelectorExpr:
		return strings.HasSuffix(x.Sel.Name, "Token") || strings.HasSuffix(x.Sel.Name, "Marker")
	case *ast.Ident:
		return paginationTokenIdents[x.Name]
	}
	return false
}
