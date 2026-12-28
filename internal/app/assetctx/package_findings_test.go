package assetctx

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type fakePackageFindings struct {
	rollup    finding.PackageRollup
	err       error
	gotAssets []string
	gotScope  []string
}

func (f *fakePackageFindings) OnPackagesOf(_ context.Context, id string, accountIn []string, _ int) (finding.PackageRollup, error) {
	f.gotAssets = append(f.gotAssets, id)
	f.gotScope = accountIn
	r := f.rollup
	r.AssetID = id
	return r, f.err
}

var imageAsset = asset.Asset{ID: "image/sha256:aaa", Name: "registry.example/app:1.0", Type: "container_image", AccountID: "111122223333"}

func keyedRollup() finding.PackageRollup {
	return finding.PackageRollup{
		AssetType: "container_image", PackagesRead: 300, InventoryKnown: true, CVEMatchable: true, KEVKnown: true,
		RollupCounts: finding.RollupCounts{Total: 14, KEV: 3, MaxScore: 92, BySeverity: map[finding.Severity]int{finding.SeverityCritical: 2}},
		Top:          []finding.Finding{{ID: "f1", Title: "CVE-2026-0001", Severity: finding.SeverityCritical, Score: 92, KnownExploited: true}},
	}
}

func TestInvestigate_ImageSummaryCountsFindingsOnItsPackages(t *testing.T) {
	pf := &fakePackageFindings{rollup: keyedRollup()}
	svc := NewService(fakeBlast{a: imageAsset}, &fakeFindings{}).WithPackageFindings(pf)
	out := svc.Investigate(context.Background(), imageAsset, match, 20)

	summary := out["investigation_summary"].(string)
	require.Contains(t, summary, "14 findings on its packages (3 KEV)")
	require.NotContains(t, summary, "0 findings", "the asset's own empty list is not the answer for an image")
	view := out["package_findings"].(PackageFindingsView)
	require.True(t, view.Known)
	require.Equal(t, 14, view.Total)
	require.Equal(t, []string{imageAsset.ID}, pf.gotAssets)
}

func TestInvestigate_ImageWithOwnFindingsKeepsThemAndAddsThePackages(t *testing.T) {
	findings := &fakeFindings{byKey: map[string][]finding.Finding{imageAsset.ID + "|": {{ID: "own", Score: 10}}}}
	svc := NewService(fakeBlast{a: imageAsset}, findings).WithPackageFindings(&fakePackageFindings{rollup: keyedRollup()})
	summary := svc.Investigate(context.Background(), imageAsset, match, 20)["investigation_summary"].(string)
	require.Contains(t, summary, "1 findings (0 critical, 0 KEV")
	require.Contains(t, summary, "14 findings on its packages (3 KEV)")
}

// With no KEV catalog behind the flags, "0 KEV" would read as "none known
// exploited": the summary says the flags were not checked.
func TestInvestigate_PackageFindingsKEVUnknownIsNotZero(t *testing.T) {
	r := keyedRollup()
	r.KEV, r.KEVKnown, r.KEVUnknownReason = 0, false, "kev_feed_disabled"
	out := NewService(fakeBlast{a: imageAsset}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: r}).
		Investigate(context.Background(), imageAsset, match, 20)
	require.Contains(t, out["investigation_summary"], "14 findings on its packages (KEV not checked)")
	view := out["package_findings"].(PackageFindingsView)
	require.False(t, view.KEVKnown)
	require.Equal(t, "kev_feed_disabled", view.KEVUnknownReason)
}

func TestInvestigate_PackageFindingsLowerBounds(t *testing.T) {
	r := keyedRollup()
	r.PackagesTruncated = true
	svc := NewService(fakeBlast{a: imageAsset}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: r})
	summary := svc.Investigate(context.Background(), imageAsset, match, 20)["investigation_summary"].(string)
	require.Contains(t, summary, "at least 14 findings on its packages")

	empty := finding.PackageRollup{AssetType: "ec2_instance"}
	vm := asset.Asset{ID: "i-1", Type: "ec2_instance"}
	svc = NewService(fakeBlast{a: vm}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: empty})
	summary = svc.Investigate(context.Background(), vm, match, 20)["investigation_summary"].(string)
	require.Contains(t, summary, "findings on its packages not measured (no complete package inventory is recorded")
	require.NotContains(t, summary, "0 findings")
}

func TestInvestigate_FailedOrUnwiredPackageFindingsAreUnknownNotZero(t *testing.T) {
	for name, svc := range map[string]*Service{
		"read error": NewService(fakeBlast{a: imageAsset}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{err: errors.New("clickhouse down")}),
		"not wired":  NewService(fakeBlast{a: imageAsset}, &fakeFindings{}),
	} {
		t.Run(name, func(t *testing.T) {
			out := svc.Investigate(context.Background(), imageAsset, match, 20)
			view := out["package_findings"].(PackageFindingsView)
			require.False(t, view.Known)
			require.NotEmpty(t, view.Reason)
			require.Nil(t, view.PackageRollupResponse)
			summary := out["investigation_summary"].(string)
			require.Contains(t, summary, "findings on its packages not measured")
			require.NotContains(t, summary, "0 findings")
			require.NotContains(t, view.Reason, "clickhouse down")
		})
	}
}

func TestInvestigate_OtherAssetTypesGetNoPackageFindings(t *testing.T) {
	pf := &fakePackageFindings{rollup: keyedRollup()}
	out := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithPackageFindings(pf).
		Investigate(context.Background(), asset.Asset{ID: "i-abc123", Type: "s3_bucket"}, match, 20)
	require.NotContains(t, out, "package_findings")
	require.Empty(t, pf.gotAssets)
}

func TestViewPackageFindings_PassesTheCallersAccounts(t *testing.T) {
	scope, _ := estatescope.New([]string{"111122223333"})
	pf := &fakePackageFindings{rollup: keyedRollup()}
	v, _, ok := ViewPackageFindings(estatescope.With(context.Background(), scope), pf, imageAsset)
	require.True(t, ok)
	require.True(t, v.Known)
	require.Equal(t, []string{"111122223333"}, pf.gotScope)

	pf.gotAssets = nil
	v, _, ok = ViewPackageFindings(estatescope.With(context.Background(), estatescope.Scope{}), pf, imageAsset)
	require.False(t, ok, "a scope of no accounts must not become no scope")
	require.False(t, v.Known)
	require.Empty(t, pf.gotAssets)
}

// A partly scanned image has packages and reads zero: that is unknown, not clean.
func TestInvestigate_ImageCoverageGapIsUnmeasuredNotZero(t *testing.T) {
	r := keyedRollup()
	r.RollupCounts = finding.RollupCounts{}
	r.Top = nil
	r.CoverageGaps = []string{finding.OSCoverageCheckID}
	svc := NewService(fakeBlast{a: imageAsset}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: r})
	summary := svc.Investigate(context.Background(), imageAsset, match, 20)["investigation_summary"].(string)
	require.Contains(t, summary, "findings on its packages not measured (some of its packages were not matched or inventoried)")
	require.NotContains(t, summary, "0 findings")

	r.Total = 3
	svc = NewService(fakeBlast{a: imageAsset}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: r})
	summary = svc.Investigate(context.Background(), imageAsset, match, 20)["investigation_summary"].(string)
	require.Contains(t, summary, "at least 3 findings on its packages")
}

// A complete inventory on an OS with no advisory feed is not clean either.
func TestInvestigate_VMWithoutAFeedIsUnmeasuredNotZero(t *testing.T) {
	r := finding.PackageRollup{AssetType: "ec2_instance", InventoryKnown: true, CVEMatchable: false, CVEGap: asset.CVEGapNoAdvisorySource}
	vm := asset.Asset{ID: "i-1", Type: "ec2_instance"}
	svc := NewService(fakeBlast{a: vm}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: r})
	summary := svc.Investigate(context.Background(), vm, match, 20)["investigation_summary"].(string)
	require.Contains(t, summary, "not measured (its OS has no advisory feed that matches its packages)")
	require.NotContains(t, summary, "0 findings")
}

// A host's vm_vuln findings are its package findings placed on the host, so
// its summary says the counts overlap; an image's own findings never hold
// them, so its summary does not.
func TestInvestigate_HostPackageFindingsSayTheyOverlap(t *testing.T) {
	r := finding.PackageRollup{InventoryKnown: true, CVEMatchable: true, RollupCounts: finding.RollupCounts{Total: 4}}
	vm := asset.Asset{ID: "i-1", Type: "ec2_instance"}
	for _, tc := range []struct {
		a    asset.Asset
		want bool
	}{{vm, true}, {imageAsset, false}} {
		svc := NewService(fakeBlast{a: tc.a}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: r})
		summary := svc.Investigate(context.Background(), tc.a, match, 20)["investigation_summary"].(string)
		require.Equal(t, tc.want, strings.Contains(summary, hostOverlapNote), tc.a.Type)
	}
}

// The asset page words a package_cve_gap as get_asset_context does: one gap,
// one sentence, on both surfaces.
func TestFrontendCVEGapWordsMatch(t *testing.T) {
	src, err := os.ReadFile("../../../frontend/src/lib/locations.ts")
	require.NoError(t, err)
	block := regexp.MustCompile(`(?s)const CVE_GAP_WORDS: Record<string, string> = \{(.*?)\n\};`).FindSubmatch(src)
	require.NotNil(t, block, "CVE_GAP_WORDS not found in locations.ts")
	fe := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\s*([a-z_]+): "([^"]*)",$`).FindAllSubmatch(block[1], -1) {
		fe[string(m[1])] = string(m[2])
	}
	require.Equal(t, cveGapPhrases, fe)
	unnamed := regexp.MustCompile(`const CVE_GAP_UNNAMED = "([^"]*)";`).FindSubmatch(src)
	require.NotNil(t, unnamed, "CVE_GAP_UNNAMED not found in locations.ts")
	require.Equal(t, cveGapPhrase("no such gap"), string(unnamed[1]))
}

// Each package_cve_gap names its own gap: a host whose feed matched thousands
// of findings but whose inventory lists binary names only is not one with no
// feed, and the two call for different fixes.
func TestBoundPhrases_NameTheCVEGap(t *testing.T) {
	for gap, want := range map[string]string{
		asset.CVEGapNoSourceNames:          "binary package names only",
		asset.CVEGapEOLDistro:              "past end of life",
		asset.CVEGapNoAdvisorySource:       "no advisory feed",
		asset.CVEGapUnknownRelease:         "release could not be read",
		asset.CVEGapAdvisorySourceDisabled: "switched off",
		asset.CVEGapPackageDBUnread:        "package database could not be read",
		asset.CVEGapScanIncomplete:         "before reading every layer",
		"":                                 "cannot all be matched",
	} {
		t.Run(gap, func(t *testing.T) {
			got := boundPhrases(finding.PackageRollup{InventoryKnown: true, CVEMatchable: false, CVEGap: gap})
			require.Len(t, got, 1)
			require.Contains(t, got[0], want)
			if gap != asset.CVEGapNoAdvisorySource {
				require.NotContains(t, got[0], "no advisory feed")
			}
		})
	}
}

func TestInvestigate_SuppressedTopFindingsAreCounted(t *testing.T) {
	r := keyedRollup()
	r.Standing, r.StandingKnown = map[string]finding.Standing{"f1": {Suppressed: true}}, true
	svc := NewService(fakeBlast{a: imageAsset}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: r})
	out := svc.Investigate(context.Background(), imageAsset, match, 20)
	require.Contains(t, out["investigation_summary"], "14 findings on its packages (3 KEV, 1 of the top 1 suppressed)")
	require.True(t, out["package_findings"].(PackageFindingsView).Top[0].IsSuppressed)

	r.StandingKnown = false
	svc = NewService(fakeBlast{a: imageAsset}, &fakeFindings{}).WithPackageFindings(&fakePackageFindings{rollup: r})
	out = svc.Investigate(context.Background(), imageAsset, match, 20)
	require.Contains(t, out["investigation_summary"], "14 findings on its packages (3 KEV)", "unknown standing asserts nothing")
}
