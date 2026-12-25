package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeAdvisories struct {
	check AdvisoryCheck
	ok    bool
	err   error
}

func (f fakeAdvisories) AdvisoryCheck(context.Context, Asset) (AdvisoryCheck, bool, error) {
	return f.check, f.ok, f.err
}

// A package the advisory match has not reached has finding_count 0 because
// nothing looked: its risk is unmeasured, never a clean 0.
func TestApplyAdvisoryCheck_NotCheckedPackageIsUnmeasured(t *testing.T) {
	pkg := Asset{ID: "pkg:npm/vite@8.0.16", Type: "package"}
	base := toAssetResponse(pkg, AssetRisk{}, true)

	got := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: AdvisoryCheck{State: AdvisoryNotChecked, Reason: NotCheckedReason}, ok: true}, pkg, base)
	require.NotNil(t, got.AdvisoryCheck)
	assert.Equal(t, AdvisoryNotChecked, got.AdvisoryCheck.State)
	assert.False(t, got.RiskKnown)
	assert.Equal(t, NotCheckedReason, got.RiskUnknownReason)

	failed := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{err: errors.New("pg down")}, pkg, base)
	assert.Equal(t, AdvisoryUnknown, failed.AdvisoryCheck.State)
	assert.False(t, failed.RiskKnown, "an unread check is not a clean one")

	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	checked := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: AdvisoryCheck{State: AdvisoryChecked, CheckedAt: at}, ok: true}, pkg, base)
	assert.True(t, checked.RiskKnown)
	assert.Equal(t, &at, checked.AdvisoryCheck.CheckedAt)

	assert.Nil(t, ApplyAdvisoryCheck(t.Context(), nil, pkg, base).AdvisoryCheck)
}

// A package with no version to match, or on a feed OSV does not serve, is not
// checked either: its 0 findings are not measured.
func TestApplyAdvisoryCheck_UncheckablePackagesAreUnmeasured(t *testing.T) {
	pkg := Asset{ID: "pkg:npm/left-pad@0.0.0", Type: "package"}
	base := toAssetResponse(pkg, AssetRisk{}, true)
	for _, state := range []string{AdvisoryNotCheckable, AdvisoryOtherFeed} {
		got := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: AdvisoryCheck{State: state, Reason: "a reason"}, ok: true}, pkg, base)
		assert.False(t, got.RiskKnown, state)
		assert.Contains(t, got.RiskUnknownReason, "a reason", state)
	}
}

// A repository counts every package that is not checked, and with any of them
// its own risk is not measured either.
func TestApplyAdvisoryCheck_RepositoryCounts(t *testing.T) {
	repo := Asset{ID: "example-org/repo", Type: "github_repo"}
	base := toAssetResponse(repo, AssetRisk{}, true)
	check := SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryChecked}, {State: AdvisoryNotChecked}, {State: AdvisoryNotCheckable}}, true)
	got := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: check, ok: true}, repo, base)
	assert.Equal(t, AdvisoryNotChecked, got.AdvisoryCheck.State)
	assert.Equal(t, 3, got.AdvisoryCheck.Packages)
	assert.Equal(t, 2, got.AdvisoryCheck.NotChecked)
	assert.True(t, got.AdvisoryCheck.NotCheckedLowerBound)
	assert.False(t, got.RiskKnown, "a repository with unchecked packages has no measured risk")

	all := SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryChecked}}, false)
	assert.True(t, ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: all, ok: true}, repo, base).RiskKnown)
}

func TestSummarizeAdvisoryChecks(t *testing.T) {
	assert.Equal(t, AdvisoryChecked, SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryChecked}}, false).State)
	assert.Equal(t, AdvisoryNotChecked, SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryChecked}, {State: AdvisoryOtherFeed}}, false).State)
	assert.Equal(t, AdvisoryUnknown, SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryChecked}}, true).State,
		"a truncated read cannot say every package was checked")
	assert.Equal(t, AdvisoryNotChecked, SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryNotCheckable}}, false).State)
}
