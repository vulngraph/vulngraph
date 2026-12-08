package note

import (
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
