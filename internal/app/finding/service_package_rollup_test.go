package finding

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// fakePackageSource serves one asset's package list the way asset.Service does:
// an account-limited caller outside the asset's account gets ErrNotFound.
type fakePackageSource struct {
	pkgs      asset.InstalledPackages
	account   string
	err       error
	gotFilter asset.PackagesFilter
}

func (f *fakePackageSource) PackagesOf(_ context.Context, id string, flt asset.PackagesFilter) (asset.InstalledPackages, error) {
	f.gotFilter = flt
	if f.err != nil {
		return asset.InstalledPackages{}, f.err
	}
	if len(flt.AccountIn) > 0 && !slices.Contains(flt.AccountIn, f.account) {
		return asset.InstalledPackages{}, asset.ErrNotFound
	}
	out := f.pkgs
	out.AssetID = id
	return out, nil
}

type fakeRollupRepo struct {
	counts   RollupCounts
	rows     map[string]Finding
	rollErr  error
	byIDsErr error
	// byResource and byResErr back the coverage-finding read of an image.
	byResource map[string][]Finding
	byResErr   error
	rolled     int
	gotTop     int
}

func (f *fakeRollupRepo) RollupOpenOnPackages(_ context.Context, _ []string, top int) (RollupCounts, error) {
	f.rolled++
	f.gotTop = top
	return f.counts, f.rollErr
}

func (f *fakeRollupRepo) ByIDs(_ context.Context, ids []string) ([]Finding, error) {
	if f.byIDsErr != nil {
		return nil, f.byIDsErr
	}
	var out []Finding
	for _, id := range ids {
		if row, ok := f.rows[id]; ok {
			out = append(out, row)
		}
	}
	return out, nil
}

func (f *fakeRollupRepo) ByResourceIDs(_ context.Context, ids []string) ([]Finding, error) {
	if f.byResErr != nil {
		return nil, f.byResErr
	}
	var out []Finding
	for _, id := range ids {
		out = append(out, f.byResource[id]...)
	}
	return out, nil
}

type rollupSuppressions struct {
	active, expired map[string]struct{}
	err             error
}

func (f rollupSuppressions) SuppressionStates(context.Context) (map[string]struct{}, map[string]struct{}, error) {
	return f.active, f.expired, f.err
}

func rollupFixture() (*fakePackageSource, *fakeRollupRepo) {
	pkgs := &fakePackageSource{
		account: "111122223333",
		pkgs: asset.InstalledPackages{
			Type: "container_image", PackageIDs: []string{"pkg:deb/d/openssl@3.0.1", "pkg:deb/d/zlib@1.2.0"}, InventoryKnown: true, CVEMatchable: true,
		},
	}
	repo := &fakeRollupRepo{
		counts: RollupCounts{
			Total: 14, KEV: 3, MaxScore: 92, Unscored: 1,
			BySeverity: map[Severity]int{SeverityCritical: 2, SeverityHigh: 12},
			TopRefs:    []RollupRef{{ID: "f1", Score: 92, KnownExploited: true}, {ID: "f2", Score: 70}},
		},
		rows: map[string]Finding{
			"f1": {ID: "f1", Title: "CVE-2026-0001", ResourceID: "pkg:deb/d/openssl@3.0.1", Severity: SeverityCritical, Score: 92, ScoreBand: "page", KnownExploited: true,
				Metadata: map[string]string{"package": "openssl", "version": "3.0.1", "fixed_version": "3.0.9"}},
			"f2": {ID: "f2", Title: "CVE-2026-0002", ResourceID: "pkg:deb/d/zlib@1.2.0", Severity: SeverityHigh, Score: 70, ScoreBand: "high"},
		},
	}
	return pkgs, repo
}

func TestOnPackagesOf_RollsUpKEVsAndTopFindings(t *testing.T) {
	pkgs, repo := rollupFixture()
	got, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "image/sha256:aaa", nil, 0)
	require.NoError(t, err)

	require.Equal(t, 14, got.Total)
	require.Equal(t, 3, got.KEV)
	require.Equal(t, 1, got.Unscored)
	require.Equal(t, uint8(92), got.MaxScore)
	require.Equal(t, "page", got.MaxScoreBand)
	require.Equal(t, 2, got.BySeverity[SeverityCritical])
	require.Equal(t, 2, got.PackagesRead)
	require.False(t, got.AtLeast())
	require.Equal(t, DefaultRollupTop, repo.gotTop)
	require.Len(t, got.Top, 2)
	require.Equal(t, "f1", got.Top[0].ID)
	require.Equal(t, "3.0.9", got.Top[0].Metadata["fixed_version"])
}

func TestOnPackagesOf_TopIsClamped(t *testing.T) {
	pkgs, repo := rollupFixture()
	_, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "image/sha256:aaa", nil, 1000)
	require.NoError(t, err)
	require.Equal(t, MaxRollupTop, repo.gotTop)
}

func TestOnPackagesOf_LowerBounds(t *testing.T) {
	t.Run("truncated package list", func(t *testing.T) {
		pkgs, repo := rollupFixture()
		pkgs.pkgs.Truncated = true
		got, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "image/sha256:aaa", nil, 5)
		require.NoError(t, err)
		require.True(t, got.PackagesTruncated)
		require.True(t, got.AtLeast())
	})
	t.Run("inventory not known", func(t *testing.T) {
		pkgs, repo := rollupFixture()
		pkgs.pkgs.InventoryKnown = false
		got, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "vm/1", nil, 5)
		require.NoError(t, err)
		require.True(t, got.AtLeast())
	})
	t.Run("no packages is not clean", func(t *testing.T) {
		pkgs, repo := rollupFixture()
		pkgs.pkgs = asset.InstalledPackages{Type: "container_image"}
		got, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "image/sha256:empty", nil, 5)
		require.NoError(t, err)
		require.Zero(t, got.Total)
		require.False(t, got.InventoryKnown, "total 0 over no packages must not read as measured")
		require.True(t, got.AtLeast())
		require.Zero(t, repo.rolled, "an empty package list needs no findings read")
		require.NotNil(t, got.BySeverity)
	})
}

func TestOnPackagesOf_ReadErrorsAreErrors(t *testing.T) {
	boom := errors.New("clickhouse down")
	for name, tc := range map[string]func(*fakePackageSource, *fakeRollupRepo){
		"package list": func(p *fakePackageSource, _ *fakeRollupRepo) { p.err = boom },
		"counts":       func(_ *fakePackageSource, r *fakeRollupRepo) { r.rollErr = boom },
		"hydration":    func(_ *fakePackageSource, r *fakeRollupRepo) { r.byIDsErr = boom },
		"coverage":     func(_ *fakePackageSource, r *fakeRollupRepo) { r.byResErr = boom },
	} {
		t.Run(name, func(t *testing.T) {
			pkgs, repo := rollupFixture()
			tc(pkgs, repo)
			got, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "image/sha256:aaa", nil, 5)
			require.ErrorIs(t, err, boom)
			require.Zero(t, got.Total, "a failed read returns no rollup at all")
		})
	}
}

func TestOnPackagesOf_ScopeIsAppliedToTheAsset(t *testing.T) {
	pkgs, repo := rollupFixture()
	svc := NewPackageRollupService(pkgs, repo)

	_, err := svc.OnPackagesOf(context.Background(), "image/sha256:aaa", []string{"111122223333"}, 5)
	require.NoError(t, err)
	require.Equal(t, []string{"111122223333"}, pkgs.gotFilter.AccountIn)

	repo.rolled = 0
	_, err = svc.OnPackagesOf(context.Background(), "image/sha256:aaa", []string{"999900001111"}, 5)
	require.ErrorIs(t, err, asset.ErrNotFound)
	require.Zero(t, repo.rolled, "package findings are shared across accounts: nothing is read through an image outside the scope")
}

func TestRollupCountsMerge(t *testing.T) {
	a := RollupCounts{Total: 2, KEV: 1, MaxScore: 50, BySeverity: map[Severity]int{SeverityHigh: 2},
		TopRefs: []RollupRef{{ID: "a1", Score: 50, KnownExploited: true}, {ID: "a2", Score: 10}}}
	b := RollupCounts{Total: 3, KEV: 0, Unscored: 1, MaxScore: 80, BySeverity: map[Severity]int{SeverityHigh: 1, SeverityLow: 2},
		TopRefs: []RollupRef{{ID: "b1", Score: 80}, {ID: "b0", Score: 50}}}
	var sum RollupCounts
	sum.merge(a, 3)
	sum.merge(b, 3)

	require.Equal(t, 5, sum.Total)
	require.Equal(t, 1, sum.KEV)
	require.Equal(t, 1, sum.Unscored)
	require.Equal(t, uint8(80), sum.MaxScore)
	require.Equal(t, map[Severity]int{SeverityHigh: 3, SeverityLow: 2}, sum.BySeverity)
	var ids []string
	for _, r := range sum.TopRefs {
		ids = append(ids, r.ID)
	}
	require.Equal(t, []string{"b1", "a1", "b0"}, ids, "score first, known-exploited before a tie, then id")
}

func coverageFinding(check string, resolved bool) Finding {
	f := Finding{ID: "cov-" + check, CheckID: check, ResourceID: "image/sha256:aaa", Type: "coverage"}
	if resolved {
		f.ResolvedAt = time.Now()
	}
	return f
}

// A partly scanned image still has runs_package edges, so its zero is not clean.
func TestOnPackagesOf_ImageCoverageGapMakesTheCountALowerBound(t *testing.T) {
	for _, check := range []string{OSCoverageCheckID, LanguageCoverageCheckID} {
		t.Run(check, func(t *testing.T) {
			pkgs, repo := rollupFixture()
			repo.counts = RollupCounts{}
			repo.byResource = map[string][]Finding{"image/sha256:aaa": {coverageFinding(check, false)}}
			got, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "image/sha256:aaa", nil, 5)
			require.NoError(t, err)
			require.Equal(t, []string{check}, got.CoverageGaps)
			require.Equal(t, []string{BoundCoverageGap}, got.LowerBounds())
			require.True(t, got.AtLeast())
			require.True(t, got.Unmeasured(), "0 findings over a partly matched image is unknown, not clean")
		})
	}
	t.Run("resolved or unrelated findings are no gap", func(t *testing.T) {
		pkgs, repo := rollupFixture()
		repo.byResource = map[string][]Finding{"image/sha256:aaa": {
			coverageFinding(OSCoverageCheckID, true), {ID: "other", CheckID: "CVE-2026-1", ResourceID: "image/sha256:aaa"}}}
		got, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "image/sha256:aaa", nil, 5)
		require.NoError(t, err)
		require.Empty(t, got.CoverageGaps)
		require.False(t, got.AtLeast())
	})
	t.Run("a VM has no coverage finding read", func(t *testing.T) {
		pkgs, repo := rollupFixture()
		pkgs.pkgs.Type = "ec2_instance"
		repo.byResErr = errors.New("must not be read")
		_, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "vm/1", nil, 5)
		require.NoError(t, err)
	})
}

// A complete inventory on an OS with no advisory feed cannot say "no CVEs".
func TestOnPackagesOf_VMWithoutAFeedIsNotClean(t *testing.T) {
	pkgs, repo := rollupFixture()
	pkgs.pkgs.Type, pkgs.pkgs.CVEMatchable = "ec2_instance", false
	repo.counts = RollupCounts{}
	got, err := NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "vm/1", nil, 5)
	require.NoError(t, err)
	require.True(t, got.InventoryKnown)
	require.Equal(t, []string{BoundCVENotMatchable}, got.LowerBounds())
	require.True(t, got.Unmeasured())

	pkgs.pkgs.CVEMatchable = true
	got, err = NewPackageRollupService(pkgs, repo).OnPackagesOf(context.Background(), "vm/1", nil, 5)
	require.NoError(t, err)
	require.False(t, got.Unmeasured(), "a matchable, complete VM with none is a real zero")
}

func TestOnPackagesOf_TopCarriesSuppressionStanding(t *testing.T) {
	pkgs, repo := rollupFixture()
	sup := rollupSuppressions{active: map[string]struct{}{"f1": {}}, expired: map[string]struct{}{"f2": {}}}
	got, err := NewPackageRollupService(pkgs, repo).WithSuppressions(sup).OnPackagesOf(context.Background(), "image/sha256:aaa", nil, 5)
	require.NoError(t, err)
	require.True(t, got.StandingKnown)
	require.Equal(t, Standing{Suppressed: true}, got.Standing["f1"])
	require.Equal(t, Standing{ExceptionExpired: true}, got.Standing["f2"])

	for name, svc := range map[string]*PackageRollupService{
		"lookup failed": NewPackageRollupService(pkgs, repo).WithSuppressions(rollupSuppressions{err: errors.New("pg down")}),
		"not wired":     NewPackageRollupService(pkgs, repo),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := svc.OnPackagesOf(context.Background(), "image/sha256:aaa", nil, 5)
			require.NoError(t, err, "the counts do not depend on the standing")
			require.False(t, got.StandingKnown)
			require.Empty(t, got.Standing)
			require.Equal(t, 14, got.Total)
		})
	}
}
