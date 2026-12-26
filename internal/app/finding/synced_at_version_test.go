package finding

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A synced_at names one row of an identity: a reader that caches rows by
// (source, id, synced_at) (ADR 115) would serve the wrong row if two writes
// shared one. Upsert dedupes an identity within a call (lastPerIdentity), and
// version never repeats across calls, even on a clock that stands still or
// steps back.
func TestUpsertVersionsNeverRepeat(t *testing.T) {
	clock := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	r := NewCHRepo(nil, WithClock(func() time.Time { return clock }))
	first := r.version()
	second := r.version()
	require.True(t, second.After(first), "a clock that stands still")
	clock = clock.Add(-time.Hour)
	third := r.version()
	require.True(t, third.After(second), "a clock that steps back")
	clock = clock.Add(2 * time.Hour)
	require.Equal(t, clock, r.version(), "a clock that moves on is used as is")

	rows := lastPerIdentity(t.Context(), []Finding{
		{ID: "a", Source: "cspm", Title: "old"}, {ID: "a", Source: "cspm", Title: "new"}, {ID: "a", Source: "iac"},
	})
	require.Equal(t, []Finding{{ID: "a", Source: "cspm", Title: "new"}, {ID: "a", Source: "iac"}}, rows,
		"one row per (source, id) in one Upsert")
}

var insertIntoFindings = regexp.MustCompile(`(?i)INSERT\s+INTO\s+findings\b`)

// Upsert is the only writer of findings rows, and it stamps them with
// version(): no other code in the package names the insert statement.
func TestFindingsHaveOneVersionedWriter(t *testing.T) {
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	var writers []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BasicLit:
					if n.Kind == token.STRING && insertIntoFindings.MatchString(n.Value) {
						require.Equal(t, "repo.go", name, "%s holds a findings insert", name)
					}
				case *ast.FuncDecl:
					ast.Inspect(n.Body, func(m ast.Node) bool {
						if id, ok := m.(*ast.Ident); ok && id.Name == "insertFindings" {
							writers = append(writers, name+":"+n.Name.Name)
						}
						return true
					})
					if n.Name.Name == "Upsert" && name == "repo.go" {
						require.True(t, callsVersion(n), "Upsert stamps synced_at with version()")
					}
				}
				return true
			})
		}
	}
	require.Equal(t, []string{"repo.go:Upsert"}, writers, "only Upsert writes findings rows")
}

func callsVersion(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "version" {
				found = true
			}
		}
		return true
	})
	return found
}
