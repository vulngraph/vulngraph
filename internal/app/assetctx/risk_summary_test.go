package assetctx

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The summary names the asset's risk by its worst enriched finding score, the
// same number as max_score. The stored RiskScore is the graph's severity floor
// (0 below high) and must never be printed as "risk score 0/100" beside a
// scored finding.
func TestInvestigate_SummaryRiskIsTheWorstFindingScore(t *testing.T) {
	vm := asset.Asset{ID: "i-1", Name: "web", Type: "ec2_instance", RiskScore: 0}
	for _, tc := range []struct {
		name     string
		findings []finding.Finding
		fail     bool
		want     string
	}{
		{"medium finding on an internet-facing instance", []finding.Finding{{ID: "f1", Score: 50}, {ID: "f2", Score: 20}}, false, "(worst finding score 50/100)"},
		{"no findings", nil, false, "(no findings on the asset)"},
		{"findings not yet scored", []finding.Finding{{ID: "f1", Score: 0}}, false, "(finding risk unmeasured: no finding is scored yet)"},
		{"findings read failed", nil, true, "(finding risk unmeasured)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var src FindingLister = &fakeFindings{byKey: map[string][]finding.Finding{vm.ID + "|": tc.findings}}
			if tc.fail {
				src = failingFindings{}
			}
			svc := NewService(fakeBlast{a: vm}, src)
			summary := svc.Investigate(context.Background(), vm, match, 20)["investigation_summary"].(string)
			require.Contains(t, summary, tc.want)
			require.NotContains(t, summary, "risk score")
		})
	}
}

// An enriched finding scored 0 is a measured 0, never "unmeasured".
func TestFindingRiskPart_EnrichedZeroIsMeasured(t *testing.T) {
	scoredZero := []finding.Finding{{ID: "f1", Score: 0, ScoreBand: "monitor", EnrichedAt: time.Now()}}
	require.Equal(t, "worst finding score 0/100", findingRiskPart(scoredZero, false))
}

// An image's own findings are not its risk (its packages' findings are), so
// the summary does not present them as the image's worst score.
func TestInvestigate_ImageSummarySaysOwnFindingsOnly(t *testing.T) {
	img := asset.Asset{ID: "image/sha256:1", Name: "app", Type: "container_image"}
	src := &fakeFindings{byKey: map[string][]finding.Finding{img.ID + "|": {{ID: "f1", Score: 20, EnrichedAt: time.Now()}}}}
	summary := NewService(fakeBlast{a: img}, src).Investigate(context.Background(), img, match, 20)["investigation_summary"].(string)
	require.Contains(t, summary, "own findings only, not the image's risk: worst finding score 20/100")
}

func TestFindingRiskPart_AtLeastWhenTheReadWasCapped(t *testing.T) {
	require.Equal(t, "worst finding score at least 70/100", findingRiskPart([]finding.Finding{{Score: 70}}, true))
}

type fakeAdvisoryChecks struct {
	check asset.AdvisoryCheck
	err   error
}

func (f fakeAdvisoryChecks) AdvisoryCheck(context.Context, asset.Asset) (asset.AdvisoryCheck, bool, error) {
	return f.check, true, f.err
}

// A repository whose packages were not all checked against advisories has a
// floor for a finding count, not an exact one, and the summary says why,
// naming the unchecked packages.
func TestInvestigate_UncheckedAdvisoriesMakeTheCountAFloor(t *testing.T) {
	repo := asset.Asset{ID: "example-org/app", Name: "example-org/app", Type: "github_repo"}
	src := &fakeFindings{byKey: map[string][]finding.Finding{repo.ID + "|": {{ID: "f1", Score: 40, EnrichedAt: time.Now()}}}}
	cut := asset.SummarizeAdvisoryChecks(nil, []asset.AdvisoryCheck{{State: asset.AdvisoryChecked}}, true)
	pkgs := []asset.Asset{{ID: "pkg:npm/left-pad@1.0.0", Metadata: map[string]string{"package": "left-pad", "version": "1.0.0"}}}
	unchecked := asset.SummarizeAdvisoryChecks(pkgs, []asset.AdvisoryCheck{{State: asset.AdvisoryNotChecked}}, false)
	for name, tc := range map[string]struct {
		r    fakeAdvisoryChecks
		want string
	}{
		"read stopped at its bound": {fakeAdvisoryChecks{check: cut}, "the read stopped at that bound"},
		"a package not checked":     {fakeAdvisoryChecks{check: unchecked}, "(left-pad@1.0.0)"},
		"check unreadable":          {fakeAdvisoryChecks{err: context.DeadlineExceeded}, "could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			out := NewService(fakeBlast{a: repo}, src).WithAdvisoryChecks(tc.r).Investigate(context.Background(), repo, match, 20)
			summary := out["investigation_summary"].(string)
			require.Contains(t, summary, "at least 1 findings")
			require.Contains(t, summary, "not a clean count: ")
			require.Contains(t, summary, tc.want)
			require.Contains(t, summary, "worst finding score at least 40/100")
			require.Equal(t, true, out["findings_count_at_least"])
			require.Contains(t, out["findings_count_at_least_reason"], tc.want)
		})
	}

	done := fakeAdvisoryChecks{check: asset.AdvisoryCheck{State: asset.AdvisoryChecked}}
	out := NewService(fakeBlast{a: repo}, src).WithAdvisoryChecks(done).Investigate(context.Background(), repo, match, 20)
	require.Contains(t, out["investigation_summary"].(string), "— 1 findings (")
	require.NotContains(t, out, "findings_count_at_least")
}

type failingFindings struct{}

func (failingFindings) List(context.Context, finding.Filter) ([]finding.Finding, error) {
	return nil, context.DeadlineExceeded
}
