package jobs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

// Every eligible digest backing off leaves the hop nothing to scan — and its
// running images' last-known packages are still kept live.
func TestImageVulnWorker_AllBackedOffStillKeepsPackagesLive(t *testing.T) {
	edges := &fakeImageEdges{
		running:  map[string]bool{"image/sha256:off": true},
		packages: map[string][]asset.Edge{"image/sha256:off": pkgEdges("sha256:off", "pkg:npm/lodash@4")},
	}
	cursor := &fakeCursor{states: map[string]imageScanState{
		"sha256:off": {failures: 5, attemptedAt: time.Now().Add(-time.Hour)},
	}}
	scanner := &fakeImageScanner{}
	w := &ImageVulnWorker{scanner: scanner, cursor: cursor, edges: edges,
		images: &fakeImageStore{imgs: []asset.Asset{imageAsset("sha256:off")}},
		assets: &fakeIngester{}, findings: &fakeFindingStore{}}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Empty(t, scanner.got)
	require.ElementsMatch(t, edges.packages["image/sha256:off"], edges.restamped)
}

// Targets the sweep's deadline stops it from dispatching are unscanned, not
// failed: no finding, but their last-known packages are kept live.
func TestImageVulnWorker_DeadlineUnreachedTargetsKeepPackagesLive(t *testing.T) {
	edges := &fakeImageEdges{
		running:  map[string]bool{"image/sha256:late": true},
		packages: map[string][]asset.Edge{"image/sha256:late": pkgEdges("sha256:late", "pkg:pypi/requests@2")},
	}
	findings := &fakeFindingStore{}
	scanner := &fakeImageScanner{}
	w := &ImageVulnWorker{scanner: scanner, edges: edges,
		images: &fakeImageStore{imgs: []asset.Asset{imageAsset("sha256:late")}},
		assets: &fakeIngester{}, findings: findings}
	// Already inside sweepDeadlineMargin: the dispatch loop stops before the first scan.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.Error(t, w.Work(ctx, &river.Job[RefreshImageVulnArgs]{}), "had work, did none of it")
	require.Empty(t, scanner.got)
	require.ElementsMatch(t, edges.packages["image/sha256:late"], edges.restamped)
	require.Empty(t, findings.recorded, "not reaching an image is not the image's failure")
}

// A scan that succeeded but read the image only in part keeps the earlier
// complete scan's edges live: the lost layers' packages exist nowhere else.
func TestImageVulnWorker_IncompleteScanKeepsLastKnownPackagesLive(t *testing.T) {
	edges := &fakeImageEdges{
		running: map[string]bool{"image/sha256:big": true},
		packages: map[string][]asset.Edge{
			"image/sha256:big": pkgEdges("sha256:big", "pkg:deb/debian/openssl@3", "pkg:npm/lodash@4"),
		},
	}
	w := &ImageVulnWorker{
		scanner: &fakeImageScanner{byDigest: map[string]imagevuln.Result{"sha256:big": {
			OSCVEGap: asset.CVEGapScanIncomplete,
			Edges:    pkgEdges("sha256:big", "pkg:npm/lodash@4"),
		}}},
		edges:  edges,
		images: &fakeImageStore{imgs: []asset.Asset{imageAsset("sha256:big")}},
		assets: &fakeIngester{}, findings: &fakeFindingStore{},
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.ElementsMatch(t, edges.packages["image/sha256:big"], edges.restamped)
}

// An image with nothing inventoriable (busybox, pause, a non-Go static binary)
// is told so — not told to grant pull access it already has.
func TestImageVulnWorker_NoManifestsHasItsOwnWording(t *testing.T) {
	findings := &fakeFindingStore{}
	w := &ImageVulnWorker{
		scanner: &scriptedImageScanner{errs: map[string]error{
			"sha256:pause": fmt.Errorf("ScanImage: open image: %w", imagevuln.ErrNoManifests),
		}},
		edges:  &fakeImageEdges{running: map[string]bool{"image/sha256:pause": true}},
		images: &fakeImageStore{imgs: []asset.Asset{imageAsset("sha256:pause")}},
		assets: &fakeIngester{}, findings: findings,
	}
	require.Error(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Len(t, findings.recorded, 2)
	f := findings.recorded[0]
	require.Equal(t, "no_manifests", f.Metadata["scan_outcome"])
	require.Contains(t, f.Title, "no package inventory")
	require.NotContains(t, f.Remediation, "pull access")
	require.Equal(t, finding.OSCoverageCheckID, findings.recorded[1].CheckID)
	require.Equal(t, "no_manifests", findings.recorded[1].Metadata["scan_outcome"])
}

// The language-coverage finding closes when a scan misses no language package,
// and stays open while it still does — independently of the OS gap.
func TestImageVulnWorker_ResolvesLanguageCoverageIndependently(t *testing.T) {
	findings := &fakeFindingStore{list: []finding.Finding{
		{ID: imagevuln.LanguageCoverageFindingID("sha256:fixed")},
		{ID: imagevuln.LanguageCoverageFindingID("sha256:still")},
	}}
	w := &ImageVulnWorker{
		scanner: &fakeImageScanner{byDigest: map[string]imagevuln.Result{
			"sha256:fixed": {OSCVEGap: asset.CVEGapEOLDistro},
			"sha256:still": {LanguageGap: "the 512 MiB Go build-info probe budget was spent"},
		}},
		images:   &fakeImageStore{imgs: []asset.Asset{imageAsset("sha256:fixed"), imageAsset("sha256:still")}},
		assets:   &fakeIngester{},
		findings: findings,
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Len(t, findings.resolved, 1)
	require.Equal(t, imagevuln.LanguageCoverageFindingID("sha256:fixed"), findings.resolved[0].ID)
}

// A walk cut short at the stream cap reports no language gap only because it
// never reached the lost layers: that is not a reading, and the language
// finding an earlier scan opened stays open.
func TestImageVulnWorker_PartialWalkKeepsLanguageCoverageOpen(t *testing.T) {
	findings := &fakeFindingStore{list: []finding.Finding{{ID: imagevuln.LanguageCoverageFindingID("sha256:big")}}}
	w := &ImageVulnWorker{
		scanner:  &fakeImageScanner{byDigest: map[string]imagevuln.Result{"sha256:big": {OSCVEGap: asset.CVEGapScanIncomplete}}},
		images:   &fakeImageStore{imgs: []asset.Asset{imageAsset("sha256:big")}},
		assets:   &fakeIngester{},
		findings: findings,
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Empty(t, findings.resolved)
}

type scratchImageSource struct{}

func (scratchImageSource) Open(context.Context, string, string) (fs.FS, func(), error) {
	return nil, nil, fmt.Errorf("scratch: %w", imagevuln.ErrNoManifests)
}

type scratchCommitQuerier struct{}

func (scratchCommitQuerier) VulnsFor(context.Context, []imagevuln.Package) (map[imagevuln.Package][]imagevuln.Vuln, error) {
	return nil, nil
}
func (scratchCommitQuerier) VulnsForCommits(_ context.Context, commits []string) (map[string][]imagevuln.Vuln, error) {
	return map[string][]imagevuln.Vuln{commits[0]: {{CheckID: "CVE-2099-1111", Title: "synthetic"}}}, nil
}

func TestImageVulnWorker_NoManifestsRecordsCommitAndCoverage(t *testing.T) {
	f := finding.Finding{ID: "commit", Source: "supply_chain", ResourceType: "container_image", ResourceID: "image/sha256:scratch", Metadata: map[string]string{"origin": "image_commit"}}
	store := &fakeFindingStore{}
	cursor := &fakeCursor{}
	w := &ImageVulnWorker{
		scanner: imagevuln.New(scratchImageSource{}, scratchCommitQuerier{}),
		edges:   &fakeImageEdges{running: map[string]bool{f.ResourceID: true}},
		images:  &fakeImageStore{imgs: []asset.Asset{{ID: f.ResourceID, Type: "container_image", Metadata: map[string]string{"image_id": "sha256:scratch", "image_ref": "registry.example/service:0123456789abcdef0123456789abcdef01234567"}}}},
		assets:  &fakeIngester{}, findings: store, cursor: cursor,
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Equal(t, []string{"sha256:scratch"}, cursor.marked)
	require.Empty(t, cursor.failed)
	require.Len(t, store.recorded, 3)
	require.Equal(t, "image_commit", store.recorded[0].Metadata["origin"])
	require.Equal(t, "CVE-2099-1111", store.recorded[0].CheckID)
	require.Equal(t, "no_manifests", store.recorded[1].Metadata["scan_outcome"])
	require.Equal(t, finding.OSCoverageCheckID, store.recorded[2].CheckID)
	require.Equal(t, asset.CVEGapScanIncomplete, store.recorded[2].Metadata[asset.MetaPackageCVEGap])
	require.Equal(t, "no_manifests", store.recorded[2].Metadata["scan_outcome"])
	require.Empty(t, store.resolved)
}

type cleanScratchCommitQuerier struct{ scratchCommitQuerier }

func (cleanScratchCommitQuerier) VulnsForCommits(context.Context, []string) (map[string][]imagevuln.Vuln, error) {
	return nil, nil
}

func TestImageVulnWorker_TagCommitDoesNotWithdrawOtherCommit(t *testing.T) {
	commitA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	old := finding.Finding{ID: "old", Source: "supply_chain", ResourceID: "image/sha256:scratch", Metadata: map[string]string{"origin": "image_commit", "commit": commitA}}
	store := &fakeFindingStore{list: []finding.Finding{old}}
	w := &ImageVulnWorker{scanner: imagevuln.New(scratchImageSource{}, cleanScratchCommitQuerier{}), assets: &fakeIngester{}, findings: store}
	_, _, err := w.scanImage(context.Background(), scanTarget{digest: "sha256:scratch", ref: "registry.example/service:" + commitB})
	require.NoError(t, err)
	require.Empty(t, store.resolved)
}

func TestImageVulnWorker_CleanScratchCommitPreservesPackageGap(t *testing.T) {
	commit := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	digest := "sha256:scratch"
	resource := "image/" + digest
	old := finding.Finding{ID: "withdrawn", Source: "supply_chain", ResourceID: resource, Metadata: map[string]string{"origin": "image_commit", "commit": commit}}
	store := &fakeFindingStore{list: []finding.Finding{old,
		{ID: imagevuln.ScanFailedFindingID(digest)},
		{ID: imagevuln.OSCoverageFindingID(digest)},
		{ID: imagevuln.LanguageCoverageFindingID(digest)},
	}}
	edges := &fakeImageEdges{running: map[string]bool{resource: true}, packages: map[string][]asset.Edge{resource: pkgEdges(digest, "pkg:npm/example@1")}}
	cursor := &fakeCursor{states: map[string]imageScanState{digest: {failures: 5, attemptedAt: time.Now().Add(-8 * 24 * time.Hour)}}}
	w := &ImageVulnWorker{
		scanner: imagevuln.New(scratchImageSource{}, cleanScratchCommitQuerier{}),
		images:  &fakeImageStore{imgs: []asset.Asset{{ID: resource, Metadata: map[string]string{"image_id": digest, "image_ref": "registry.example/service:" + commit}}}},
		assets:  &fakeIngester{}, findings: store, edges: edges, cursor: cursor,
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Equal(t, []string{digest}, cursor.marked)
	require.Empty(t, cursor.failed)
	require.ElementsMatch(t, edges.packages[resource], edges.restamped)
	require.Len(t, store.resolved, 1)
	require.Equal(t, old.ID, store.resolved[0].ID)
	require.Equal(t, finding.ReasonWithdrawn, store.reasons[old.ID])
	require.Len(t, store.recorded, 2)
	require.Equal(t, "no_manifests", store.recorded[0].Metadata["scan_outcome"])
	require.Equal(t, finding.OSCoverageCheckID, store.recorded[1].CheckID)
	require.Equal(t, asset.CVEGapScanIncomplete, store.recorded[1].Metadata[asset.MetaPackageCVEGap])
}

func TestImageVulnWorker_ReconcileWithdrawnCommits(t *testing.T) {
	commit := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	old := finding.Finding{ID: "old", Source: "supply_chain", ResourceType: "container_image", ResourceID: "image/sha256:a", Metadata: map[string]string{"origin": "image_commit", "commit": commit}}
	keep := old
	keep.ID = "keep"
	unrelated := old
	unrelated.ID = "other"
	unrelated.Metadata = map[string]string{"origin": "other"}
	different := old
	different.ID = "different"
	different.Metadata = map[string]string{"origin": "image_commit", "commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	unknown := old
	unknown.ID = "unknown"
	unknown.Metadata = map[string]string{"origin": "image_commit"}
	store := &fakeFindingStore{list: []finding.Finding{old, keep, unrelated, different, unknown}}
	w := &ImageVulnWorker{findings: store, scanner: &fakeImageScanner{byDigest: map[string]imagevuln.Result{"sha256:a": {CommitScanned: true, ScannedCommit: commit, Findings: []finding.Finding{keep}}}}, assets: &fakeIngester{}}
	_, _, err := w.scanImage(context.Background(), scanTarget{digest: "sha256:a"})
	require.NoError(t, err)
	require.Equal(t, finding.ReasonWithdrawn, store.reasons["old"])
	require.Len(t, store.resolved, 1)
	require.Equal(t, "image/sha256:a", store.gotFilters[0].ResourceID)
	require.Equal(t, "supply_chain", store.gotFilters[0].Source)
}

func TestImageVulnWorker_ReconcileCommitPages(t *testing.T) {
	store := &fakeFindingStore{}
	for i := 0; i < finding.DefaultLimit+1; i++ {
		store.list = append(store.list, finding.Finding{ID: fmt.Sprintf("commit-%03d", i), Source: "supply_chain", ResourceID: "image/sha256:a", Metadata: map[string]string{"origin": "image_commit", "commit": "aaaa"}})
	}
	w := &ImageVulnWorker{findings: store}
	require.NoError(t, w.reconcileImageCommits(context.Background(), "sha256:a", "aaaa", nil, finding.ReasonWithdrawn))
	require.Len(t, store.resolved, finding.DefaultLimit+1)
	require.Len(t, store.gotFilters, 2)
	require.Equal(t, finding.DefaultLimit, store.gotFilters[0].Limit)
	require.Equal(t, finding.DefaultLimit, store.gotFilters[1].Limit)
	require.NotEmpty(t, store.gotFilters[1].Cursor)
}

func TestImageVulnWorker_NoManifestsReconcileError(t *testing.T) {
	readErr := errors.New("finding store unavailable")
	store := &fakeFindingStore{listErr: readErr}
	w := &ImageVulnWorker{scanner: imagevuln.New(scratchImageSource{}, scratchCommitQuerier{}), assets: &fakeIngester{}, findings: store}
	count, _, err := w.scanImage(context.Background(), scanTarget{digest: "sha256:scratch", ref: "registry.example/service:0123456789abcdef0123456789abcdef01234567"})
	require.Equal(t, 1, count)
	require.ErrorIs(t, err, readErr)
	require.NotErrorIs(t, err, imagevuln.ErrNoManifests)
	require.ErrorContains(t, err, "reconcile commits")
}

func TestImageVulnWorker_OrphanPruneDoesNotResolveCommitFindings(t *testing.T) {
	f := finding.Finding{ID: "old", Source: "supply_chain", ResourceType: "container_image", ResourceID: "image/sha256:old", Metadata: map[string]string{"origin": "image_commit"}}
	store := &fakeFindingStore{list: []finding.Finding{f}}
	cursor := &fakeCursor{states: map[string]imageScanState{"sha256:old": scannedState(time.Now().Add(-48 * time.Hour))}}
	w := &ImageVulnWorker{findings: store, cursor: cursor}
	w.pruneOrphaned(context.Background(), nil)
	require.Empty(t, store.resolved)
	w.pruneOrphaned(context.Background(), imageAssets("sha256:live"))
	require.Empty(t, store.resolved)
	require.Equal(t, 1, cursor.pruneCalls)
}

func TestImageVulnWorker_IncompleteCommitScanDoesNotWithdraw(t *testing.T) {
	f := finding.Finding{ID: "old", Source: "supply_chain", ResourceID: "image/sha256:a", Metadata: map[string]string{"origin": "image_commit"}}
	store := &fakeFindingStore{list: []finding.Finding{f}}
	w := &ImageVulnWorker{findings: store, scanner: &fakeImageScanner{byDigest: map[string]imagevuln.Result{"sha256:a": {}}}, assets: &fakeIngester{}}
	_, _, err := w.scanImage(context.Background(), scanTarget{digest: "sha256:a"})
	require.NoError(t, err)
	require.Empty(t, store.resolved)
}

func TestImageVulnWorker_DegradedInventoryDoesNotResolveRetired(t *testing.T) {
	f := finding.Finding{ID: "old", Source: "supply_chain", ResourceID: "image/sha256:old", Metadata: map[string]string{"origin": "image_commit"}}
	store := &fakeFindingStore{list: []finding.Finding{f}}
	w := &ImageVulnWorker{findings: store, cursor: &fakeCursor{states: map[string]imageScanState{"sha256:old": scannedState(time.Now().Add(-48 * time.Hour))}}}
	images := append(imageAssets("sha256:live"), asset.Asset{LastSeen: time.Now(), Metadata: map[string]string{}})
	w.pruneOrphaned(context.Background(), images)
	require.Empty(t, store.resolved)
	require.Equal(t, 1, w.cursor.(*fakeCursor).pruneCalls)
}
