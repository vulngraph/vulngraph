package finding

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A synced_at names one row of an identity: a reader that caches rows by
// (source, id, synced_at) (ADR 115) would serve the wrong row if two writes
// shared one. Upsert dedupes an identity within a call (lastPerIdentity), and
// a repo's versions never repeat across calls, even on a clock that stands
// still or steps back. A fixture that writes an older version models another
// process, so it writes through a second repo with its own clock.
func TestUpsertVersionsNeverRepeat(t *testing.T) {
	clock := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	r := NewCHRepo(nil, WithClock(func() time.Time { return clock }))
	first := r.version(t.Context())
	second := r.version(t.Context())
	require.True(t, second.After(first), "a clock that stands still")
	clock = clock.Add(-time.Hour)
	third := r.version(t.Context())
	require.True(t, third.After(second), "a clock that steps back")
	require.True(t, r.clockStepLogged, "a step back of more than versionClockStep is logged")
	clock = clock.Add(2 * time.Hour)
	require.Equal(t, clock, r.version(t.Context()), "a clock that moves on is used as is")

	other := NewCHRepo(nil, WithClock(func() time.Time { return first }))
	require.Equal(t, first, other.version(t.Context()), "another repo (another process) has its own order")

	rows := lastPerIdentity(t.Context(), []Finding{
		{ID: "a", Source: "cspm", Title: "old"}, {ID: "a", Source: "cspm", Title: "new"}, {ID: "a", Source: "iac"},
	})
	require.Equal(t, []Finding{{ID: "a", Source: "cspm", Title: "new"}, {ID: "a", Source: "iac"}}, rows,
		"one row per (source, id) in one Upsert")
}

var insertIntoFindings = regexp.MustCompile(`(?i)INSERT\s+INTO\s+findings\b`)

// Upsert is the only writer of findings rows in production code, and every
// row it appends carries version()'s stamp. Tests, which seed fixtures, and
// migrations, which move whole tables, are outside the rule.
func TestFindingsHaveOneVersionedWriter(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var inserts []string
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING && insertIntoFindings.MatchString(lit.Value) {
					inserts = append(inserts, filepath.ToSlash(path))
				}
				return true
			})
			return nil
		})
		require.NoError(t, err)
	}
	require.Equal(t, []string{"../../../internal/app/finding/repo.go"}, inserts, "the only findings insert is insertFindings")

	file, err := parser.ParseFile(token.NewFileSet(), "repo.go", nil, 0)
	require.NoError(t, err)
	var users []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "insertFindings" {
				users = append(users, fn.Name.Name)
			}
			return true
		})
		if fn.Name.Name == "Upsert" {
			require.True(t, appendsVersion(fn), "Upsert appends the value version() returned as synced_at")
		}
	}
	require.Equal(t, []string{"Upsert"}, users, "only Upsert writes findings rows")
}

// appendsVersion reports whether fn assigns r.version(...) to a name and
// passes that name to an Append call.
func appendsVersion(fn *ast.FuncDecl) bool {
	stamp := ""
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == 1 && len(as.Rhs) == 1 {
			if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "version" {
					if id, ok := as.Lhs[0].(*ast.Ident); ok {
						stamp = id.Name
					}
				}
			}
		}
		return true
	})
	if stamp == "" {
		return false
	}
	appended := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Append" {
			for _, arg := range call.Args {
				if id, ok := arg.(*ast.Ident); ok && id.Name == stamp {
					appended = true
				}
			}
		}
		return true
	})
	return appended
}
