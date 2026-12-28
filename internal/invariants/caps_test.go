package invariants

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Each cap's value is the one its source declares, so a bound that moves
// without its catalogue entry fails here instead of seeding the wrong size.
func TestCapsMatchTheirSource(t *testing.T) {
	cat, err := Load()
	require.NoError(t, err)
	require.NotEmpty(t, cat.Caps.Caps)
	for _, c := range cat.Caps.Caps {
		file, ident, ok := strings.Cut(c.Source, " ")
		require.Truef(t, ok, "cap %s: source is not '<file> <identifier>'", c.ID)
		require.Containsf(t, []string{"cap", "complete_above", "arg"}, c.Kind, "cap %s", c.ID)
		require.NotEmptyf(t, c.Over, "cap %s names no over subject", c.ID)
		if c.Kind == "cap" {
			require.NotEmptyf(t, c.At, "cap %s names no at subject", c.ID)
		}
		require.NotEmptyf(t, c.Surfaces, "cap %s names no surface", c.ID)
		path := filepath.Join(repoRoot, file)
		if c.Kind == "arg" {
			src, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Containsf(t, string(src), `"`+ident+`", `+strconv.Itoa(c.Value)+")",
				"cap %s: %s no longer defaults %s to %d", c.ID, file, ident, c.Value)
			continue
		}
		got, found := constValue(t, path, ident)
		require.Truef(t, found, "cap %s: %s declares no %s", c.ID, file, ident)
		require.Equalf(t, c.Value, got, "cap %s: %s %s", c.ID, file, ident)
	}
}

func TestKernelCapUsesTheFindingsPageContract(t *testing.T) {
	cat, err := Load()
	require.NoError(t, err)
	for _, cap := range cat.Caps.Caps {
		if cap.ID != "kernel_advisory_pages" {
			continue
		}
		require.Len(t, cap.Surfaces, 1)
		surface := cap.Surfaces[0]
		require.Equal(t, "GET /api/findings?resource_id={id}&limit=200", surface.Call.Call)
		require.Empty(t, surface.Flag)
		require.Empty(t, surface.Count)
		return
	}
	t.Fatal("kernel cap is missing")
}

func constValue(t *testing.T, path, ident string) (int, bool) {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	require.NoError(t, err)
	value, found := 0, false
	ast.Inspect(f, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if name.Name != ident || i >= len(spec.Values) {
				continue
			}
			if lit, ok := spec.Values[i].(*ast.BasicLit); ok && lit.Kind == token.INT {
				v, err := strconv.Atoi(strings.ReplaceAll(lit.Value, "_", ""))
				require.NoError(t, err)
				value, found = v, true
			}
		}
		return true
	})
	return value, found
}
