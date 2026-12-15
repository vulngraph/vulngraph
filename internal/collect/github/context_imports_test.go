package github

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The collector reads context files through the contextfile leaf and is handed the
// parser that knows what a valid claim is: it does not import the note domain.
func TestCollectorDoesNotImportTheNoteDomain(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		parsed, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
		require.NoError(t, err)
		for _, imp := range parsed.Imports {
			require.NotEqual(t, `"github.com/vulngraph/vulngraph/internal/app/note"`, imp.Path.Value, f)
		}
	}
}
