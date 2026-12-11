package finding

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// findingsReads matches a query that reads the findings table: FROM or JOIN,
// bare or database-qualified.
var findingsReads = regexp.MustCompile(`(?i)\b(FROM|JOIN)\s+(\w+\.)?findings\b`)

// TestFindingsReadersExcludeAlertOnly walks internal/ and checks every
// declaration (a query const, or a function that builds one) holding a string
// that reads the findings table: it applies NotAlertOnlyCond, or it is listed
// in alertOnlyExempt with the reason alert-only findings belong in its result
// (ADR 103). A new read fails here until someone decides which it is.
func TestFindingsReadersExcludeAlertOnly(t *testing.T) {
	root := filepath.Join("..", "..")
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if !findingsReads.Match(src) {
			return nil
		}
		for name, applies := range findingsReaderDecls(t, path, src) {
			key := rel + ":" + name
			seen[key] = true
			if _, ok := alertOnlyExempt[key]; ok {
				continue
			}
			assert.True(t, applies,
				"%s reads findings without finding.NotAlertOnlyCond: apply it, or add it to alertOnlyExempt with the reason alert-only findings belong in its result", key)
		}
		return nil
	})
	require.NoError(t, err)
	for key := range alertOnlyExempt {
		assert.True(t, seen[key], "alertOnlyExempt lists %s, which no longer reads findings; drop the entry", key)
	}
}

// findingsReaderDecls returns, per top-level declaration that holds a string
// literal reading findings, whether the declaration's code (not a comment or
// a string) refers to NotAlertOnlyCond. A const or var is keyed by its name, a
// function by its name (receiver-qualified for methods).
func findingsReaderDecls(t *testing.T, path string, src []byte) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	require.NoError(t, err)
	text := func(n ast.Node) string {
		return string(src[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
	}
	readsFindings := func(n ast.Node) bool {
		found := false
		ast.Inspect(n, func(c ast.Node) bool {
			if lit, ok := c.(*ast.BasicLit); ok && lit.Kind == token.STRING && findingsReads.MatchString(lit.Value) {
				found = true
			}
			return !found
		})
		return found
	}
	appliesCond := func(n ast.Node) bool {
		found := false
		ast.Inspect(n, func(c ast.Node) bool {
			if id, ok := c.(*ast.Ident); ok && id.Name == "NotAlertOnlyCond" {
				found = true
			}
			return !found
		})
		return found
	}
	out := map[string]bool{}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || !readsFindings(vs) {
					continue
				}
				for _, n := range vs.Names {
					out[n.Name] = appliesCond(vs)
				}
			}
		case *ast.FuncDecl:
			if !readsFindings(d) {
				continue
			}
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) == 1 {
				name = strings.TrimPrefix(text(d.Recv.List[0].Type), "*") + "." + name
			}
			out[name] = appliesCond(d)
		}
	}
	return out
}

func TestSignalsByResourceExcludesAlertOnlyOnce(t *testing.T) {
	require.Equal(t, 1, strings.Count(signalsByResource, NotAlertOnlyCond),
		"the direct-signal half; the package rollup reads supply_chain only")
}

func TestAlertOnlyExemptionsHaveReasons(t *testing.T) {
	for _, key := range slices.Sorted(func(yield func(string) bool) {
		for k := range alertOnlyExempt {
			if !yield(k) {
				return
			}
		}
	}) {
		assert.NotEmpty(t, strings.TrimSpace(alertOnlyExempt[key]), key)
	}
}

func TestAlertOnly(t *testing.T) {
	require.True(t, Finding{Source: AlertOnlySource}.AlertOnly())
	require.True(t, Finding{ID: AlertOnlyIDPrefix + "abc"}.AlertOnly())
	require.False(t, Finding{Source: "aws_guardduty", ID: "0123abcd"}.AlertOnly())
	require.True(t, AlertOnlyID("rt-0123"))
	require.False(t, AlertOnlyID("0123"))
}

// alertOnlyExempt are the findings reads that keep alert-only findings, each
// with the reason. Everything else applies NotAlertOnlyCond.
var alertOnlyExempt = map[string]string{
	"app/asset/drift.go:findingsForAssets":                                      "asset cannot import finding (finding imports asset); the drift timeline's per-asset open count is display, an asset's finding count includes its runtime alerts (ADR 103), and an alert-only finding is never enriched so it adds no score",
	"app/coverage/repo.go:qFindingSourceLiveness":                               "per-source liveness: runtime_sensor rows are reported under their own source and speak for no other",
	"app/finding/source_activity.go:sourceActivityQ":                            "per-source last-observed time: runtime_sensor rows speak only for runtime_sensor",
	"app/finding/age.go:findingAgeIntegrity":                                    "first-observation integrity of every open finding; alert-only findings are written by the same RecordObserved path",
	"app/finding/repo_observation.go:firstObservationsByIDs":                    "write path, by id: promotion's RecordObserved keeps an alert-only finding's first observation",
	"app/finding/repo_observation.go:storedObservationsByIDs":                   "write path, by id: the change gate of RecordObserved reads the stored alert-only row",
	"app/finding/repo_read.go:selectFindingByID":                                "one finding by id: the detail page shows a runtime alert",
	"app/finding/repo_read.go:selectFindingsArgMax":                             "the finding list and ByIDs: lists show runtime alerts, and promotion dedupes through ByIDs",
	"app/finding/repo_read.go:byResourceIDsQuery":                               "an asset's findings include its runtime alerts; the lifecycle callers act by id and enqueueEnrich drops alert-only findings",
	"app/finding/repo_read.go:openKeysByConnectorQ":                             "keyed by one source and one connector's provenance tag; an alert-only finding carries no connector tag",
	"app/finding/repo.go:listKeyProjectionQuery":                                "the finding list shows runtime alerts (ADR 103)",
	"app/finding/repo.go:selectFindingBaseKeys":                                 "the finding list shows runtime alerts (ADR 103)",
	"app/finding/repo_ranked_page.go:rankedPageKeys":                            "the risk-sorted finding list shows runtime alerts; they carry no score and sort last",
	"app/finding/repo.go:checkCandidates":                                       "a candidate prefilter spliced into openFindingsCTE, which applies the condition",
	"app/finding/repo.go:countByCheckID":                                        "built on openFindingsCTE, which applies the condition",
	"app/finding/repo_resolution_candidates.go:resolutionCandidatesByResources": "restricted to the cspm and iac_terraform sources",
	"app/finding/repo_enrichment_checks.go:enrichmentCheckPageQuery":            "keyed by a source from SweepRanges, whose sweepSourceRanges applies the condition",
	"app/finding/repo_sweep_candidates.go:sweepCandidatesQ":                     "keyed by a source from SweepRanges, whose sweepSourceRanges applies the condition",
	"app/finding/repo_sweep_candidates.go:sweepColdCandidatesQ":                 "keyed by a source from SweepRanges, whose sweepSourceRanges applies the condition",
	"app/finding/repo_sweep_candidates.go:sweepCandidateRowsQ":                  "keyed by a source from SweepRanges, whose sweepSourceRanges applies the condition",
	"app/finding/repo_sweep_candidates.go:sweepSeverityPresenceQ":               "keyed by a source from SweepRanges, whose sweepSourceRanges applies the condition",
	"app/finding/repo_sweep_keys.go:sweepSourceKeys":                            "keyed by a source from SweepRanges, whose sweepSourceRanges applies the condition",
	"app/finding/repo_alert_only.go:openAlertOnlySince":                         "selects the alert-only findings on purpose, for the runtime alert delivery sweep",
	"app/finding/repo_sweep_keys.go:sweepEligibleKeys":                          "keyed by a source from SweepRanges, whose sweepSourceRanges applies the condition",
}
