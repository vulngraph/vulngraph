package note

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Notes are context, never evidence: a person's or an agent's free text must
// not move a score, a decision or a suppression. The packages that compute
// those (scoring, enrichment, risk propagation in the graph store, suppression)
// are kept from importing the note domain, or assetctx and findingctx
// (which carry a resource's or finding's notes to the assistants), so a note
// cannot reach them even by accident. Runtime events from a customer's sensors
// (internal/app/runtimeevent) are the same kind of context and get the same rule.
var noteFreePackages = []string{
	"internal/app/enrich",
	"internal/app/respond",
	"internal/app/belief",
	"internal/app/correlate",
	"internal/app/policy",
	"internal/app/memory",
	"internal/app/reasoncache",
	"internal/app/graphstore",
	"internal/app/suppress",
	"internal/reason",
}

var noteCarrierImports = []string{
	"github.com/vulngraph/vulngraph/internal/app/note",
	"github.com/vulngraph/vulngraph/internal/app/assetctx",
	"github.com/vulngraph/vulngraph/internal/app/findingctx",
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent",
}

func TestScoringAndDecisionPackagesDoNotImportNotes(t *testing.T) {
	root := noteGuardModuleRoot(t)
	var offenders []string

	for _, pkg := range noteFreePackages {
		dir := filepath.Join(root, filepath.FromSlash(pkg))
		files := 0
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			files++
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range file.Imports {
				target, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					return err
				}
				for _, carrier := range noteCarrierImports {
					if target == carrier || strings.HasPrefix(target, carrier+"/") {
						rel, _ := filepath.Rel(root, path)
						offenders = append(offenders, filepath.ToSlash(rel)+" imports "+target)
					}
				}
			}
			return nil
		})
		require.NoErrorf(t, err, "walking %s", pkg)
		require.NotZerof(t, files, "%s has no Go files — drop it from noteFreePackages so the list stays honest", pkg)
	}

	sort.Strings(offenders)
	require.Emptyf(t, offenders,
		"a package that scores, decides or suppresses reads notes or runtime events:\n  %s\n\n"+
			"Notes and runtime events are free text written by people, agents and customer sensors. They are shown beside an asset or finding and "+
			"must never change a score, a decision or a suppression. Pass the information through a typed, "+
			"verified field instead, or surface it in a read-only view outside these packages.",
		strings.Join(offenders, "\n  "))
}

func noteGuardModuleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, dir, parent, "go.mod not found above the test directory")
		dir = parent
	}
}

// alertOnlyWriter is the one reviewed exception to "runtime events never
// become evidence" (ADR 103): with RUNTIME_EVENT_FINDINGS=critical, this file
// turns a critical sensor event into an alert-only finding. It is the only
// file that may build a finding with source runtime_sensor, and the domain it
// lives in may not import a package that scores, decides or suppresses, so
// promotion cannot reach them either. What keeps the finding out of those
// packages is their own finding.AlertOnly chokepoint, each with its own test.
const alertOnlyWriter = "internal/app/runtimeevent/promote.go"

func TestOnlyThePromotionPathWritesAlertOnlyFindings(t *testing.T) {
	root := noteGuardModuleRoot(t)
	var writers []string
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || !isFindingType(lit.Type) {
				return true
			}
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Source" && namesAlertOnly(kv.Value) {
					rel, _ := filepath.Rel(root, path)
					writers = append(writers, filepath.ToSlash(rel))
				}
			}
			return true
		})
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{alertOnlyWriter}, writers,
		"only the reviewed promotion path may write an alert-only runtime sensor finding (ADR 103)")

	// The promotion file imports no package that scores, decides or
	// suppresses: it records and alerts, nothing more.
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, filepath.FromSlash(alertOnlyWriter)), nil, parser.ImportsOnly)
	require.NoError(t, err)
	for _, imp := range file.Imports {
		target, _ := strconv.Unquote(imp.Path.Value)
		for _, pkg := range noteFreePackages {
			require.NotEqualf(t, "github.com/vulngraph/vulngraph/"+pkg, target,
				"%s imports %s: the promotion must not reach a package that scores, decides or suppresses", alertOnlyWriter, target)
		}
	}
}

func isFindingType(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		x, ok := v.X.(*ast.Ident)
		return ok && x.Name == "finding" && v.Sel.Name == "Finding"
	case *ast.Ident:
		return v.Name == "Finding"
	}
	return false
}

func namesAlertOnly(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		return v.Sel.Name == "AlertOnlySource"
	case *ast.Ident:
		return v.Name == "AlertOnlySource"
	case *ast.BasicLit:
		return v.Value == `"runtime_sensor"`
	}
	return false
}
