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

// A repository reports its packages' counts; its own risk is its own findings.
func TestApplyAdvisoryCheck_RepositoryCounts(t *testing.T) {
	repo := Asset{ID: "example-org/repo", Type: "github_repo"}
	base := toAssetResponse(repo, AssetRisk{}, true)
	check := SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryChecked}, {State: AdvisoryNotChecked}, {State: AdvisoryNotCheckable}}, true)
	got := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: check, ok: true}, repo, base)
	assert.Equal(t, AdvisoryNotChecked, got.AdvisoryCheck.State)
	assert.Equal(t, 3, got.AdvisoryCheck.Packages)
	assert.Equal(t, 1, got.AdvisoryCheck.NotChecked)
	assert.True(t, got.AdvisoryCheck.NotCheckedLowerBound)
	assert.True(t, got.RiskKnown)
}

func TestSummarizeAdvisoryChecks(t *testing.T) {
	assert.Equal(t, AdvisoryChecked, SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryChecked}, {State: AdvisoryOtherFeed}}, false).State)
	assert.Equal(t, AdvisoryUnknown, SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryChecked}}, true).State,
		"a truncated read cannot say every package was checked")
	assert.Equal(t, AdvisoryUnknown, SummarizeAdvisoryChecks([]AdvisoryCheck{{State: AdvisoryNotCheckable}}, false).State)
}
