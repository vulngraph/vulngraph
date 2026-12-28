package asset

import (
	"context"
	"errors"
	"fmt"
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
	check := SummarizeAdvisoryChecks(nil, []AdvisoryCheck{{State: AdvisoryChecked}, {State: AdvisoryNotChecked}, {State: AdvisoryNotCheckable}}, true)
	got := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: check, ok: true}, repo, base)
	assert.Equal(t, AdvisoryNotChecked, got.AdvisoryCheck.State)
	assert.Equal(t, 3, got.AdvisoryCheck.Packages)
	assert.Equal(t, 2, got.AdvisoryCheck.NotChecked)
	assert.True(t, got.AdvisoryCheck.NotCheckedLowerBound)
	assert.False(t, got.RiskKnown, "a repository with unchecked packages has no measured risk")

	assert.True(t, got.AdvisoryCheck.PackagesLowerBound)

	all := SummarizeAdvisoryChecks(nil, []AdvisoryCheck{{State: AdvisoryChecked}}, false)
	complete := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: all, ok: true}, repo, base)
	assert.True(t, complete.RiskKnown)
	assert.False(t, complete.AdvisoryCheck.PackagesLowerBound)
}

// A repository read cut at its package bound with every judged package
// checked still says its package count is a floor (the invariant suite's
// 2,001-package repository): nothing else would mark it.
func TestApplyAdvisoryCheck_PackagesPastTheBoundAreAFloor(t *testing.T) {
	repo := Asset{ID: "example-org/repo", Type: "github_repo"}
	check := SummarizeAdvisoryChecks(nil, []AdvisoryCheck{{State: AdvisoryChecked}, {State: AdvisoryChecked}}, true)
	got := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: check, ok: true}, repo, toAssetResponse(repo, AssetRisk{}, true))
	assert.Equal(t, 2, got.AdvisoryCheck.Packages)
	assert.Zero(t, got.AdvisoryCheck.NotChecked)
	assert.False(t, got.AdvisoryCheck.NotCheckedLowerBound)
	assert.True(t, got.AdvisoryCheck.PackagesLowerBound)
}

// A repository's not-checked reason names its first unchecked packages, so a
// reader can see which findings are missing.
func TestSummarizeAdvisoryChecks_NamesUncheckedPackages(t *testing.T) {
	pkgs := []Asset{
		{ID: "pkg:npm/a@1", Metadata: map[string]string{"package": "a", "version": "1"}},
		{ID: "pkg:npm/b@2", Name: "b"},
	}
	for i := range 6 {
		pkgs = append(pkgs, Asset{ID: fmt.Sprintf("pkg:npm/c%d@1", i)})
	}
	checks := []AdvisoryCheck{{State: AdvisoryChecked}}
	for range len(pkgs) - 1 {
		checks = append(checks, AdvisoryCheck{State: AdvisoryNotChecked})
	}
	check := SummarizeAdvisoryChecks(pkgs, checks, false)
	assert.Equal(t, 7, check.NotChecked)
	assert.Contains(t, check.Reason, "(b, pkg:npm/c0@1, pkg:npm/c1@1, pkg:npm/c2@1, pkg:npm/c3@1 and 2 more)")
	assert.NotContains(t, check.Reason, "a@1", "a checked package is not named")
}

func TestSummarizeAdvisoryChecks(t *testing.T) {
	assert.Equal(t, AdvisoryChecked, SummarizeAdvisoryChecks(nil, []AdvisoryCheck{{State: AdvisoryChecked}}, false).State)
	assert.Equal(t, AdvisoryNotChecked, SummarizeAdvisoryChecks(nil, []AdvisoryCheck{{State: AdvisoryChecked}, {State: AdvisoryOtherFeed}}, false).State)
	assert.Equal(t, AdvisoryUnknown, SummarizeAdvisoryChecks(nil, []AdvisoryCheck{{State: AdvisoryChecked}}, true).State,
		"a truncated read cannot say every package was checked")
	assert.Equal(t, AdvisoryNotChecked, SummarizeAdvisoryChecks(nil, []AdvisoryCheck{{State: AdvisoryNotCheckable}}, false).State)
}

// A read cut at its bound with every package read checked said "no package
// could be judged", which is false: it names the bound instead, and so does
// the repository's risk_unknown_reason.
func TestSummarizeAdvisoryChecks_TruncatedAllCheckedNamesTheBound(t *testing.T) {
	check := SummarizeAdvisoryChecks(nil, []AdvisoryCheck{{State: AdvisoryChecked}, {State: AdvisoryChecked}}, true)
	assert.Equal(t, AdvisoryUnknown, check.State)
	assert.NotContains(t, check.Reason, "no package")
	assert.Contains(t, check.Reason, "stopped at that bound")

	repo := Asset{ID: "example-org/repo", Type: "github_repo"}
	got := ApplyAdvisoryCheck(t.Context(), fakeAdvisories{check: check, ok: true}, repo, toAssetResponse(repo, AssetRisk{}, true))
	assert.False(t, got.RiskKnown)
	assert.Contains(t, got.RiskUnknownReason, "stopped at 2")
	assert.NotContains(t, got.RiskUnknownReason, "not every package")
}

// A list row cannot gate its risk on advisory checks (the single-asset read
// does), so a package or repository row with risk_known true says so.
func TestRowResponse_FlagsAdvisoryCheckUnread(t *testing.T) {
	for typ, want := range map[string]bool{"github_repo": true, "package": true, "ec2_instance": false} {
		row := rowResponse(ListedAsset{Asset: Asset{ID: "x", Type: typ}, RiskKnown: true}, nil)
		assert.Equal(t, want, row.AdvisoryCheckUnread, typ)
	}
	unread := rowResponse(ListedAsset{Asset: Asset{ID: "x", Type: "github_repo"}}, nil)
	assert.False(t, unread.AdvisoryCheckUnread, "an unread risk is already unknown")
}
