package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/obs"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// fakeMalFeedQuerier scripts FetchSince without a pool — MalFeedWorker.pool
// stays nil in these tests, so the watermark read/write is skipped and
// lastSHA is always "" (mirrors the cold-start path exactly; the actual
// watermark persistence is covered by MalFeedClient's own tests and the
// integration test for the sqlc query).
type fakeMalFeedQuerier struct {
	records []osv.MalRecord
	headSHA string
	skipped []osv.MalSkip
	err     error
}

func (f *fakeMalFeedQuerier) FetchSince(context.Context, string) ([]osv.MalRecord, string, []osv.MalSkip, error) {
	return f.records, f.headSHA, f.skipped, f.err
}

func TestMalFeedWorker_Work_RateLimitSnoozesWithoutFailing(t *testing.T) {
	limited := fmt.Errorf("FetchSince: %w", &osv.RateLimitedError{Status: 403, ResetAt: time.Now().Add(20 * time.Minute)})
	w := &MalFeedWorker{querier: &fakeMalFeedQuerier{err: limited}, assets: &fakePackageStore{}, findings: &fakeFindingStore{}}

	err := w.Work(t.Context(), &river.Job[RefreshMalFeedArgs]{})

	var snooze *rivertype.JobSnoozeError
	require.ErrorAs(t, err, &snooze, "a rate limit must snooze, not fail an attempt")
	require.InDelta(t, (20 * time.Minute).Seconds(), snooze.Duration.Seconds(), 5)
}

func TestMalFeedSnoozeDelay_Bounds(t *testing.T) {
	require.Equal(t, malFeedSnoozeMin, malFeedSnoozeDelay(-time.Hour), "a reset already in the past must not hot-loop")
	require.Equal(t, 30*time.Minute, malFeedSnoozeDelay(30*time.Minute))
	require.Equal(t, malFeedSnoozeMax, malFeedSnoozeDelay(48*time.Hour), "a bad header must not park the feed for days")
}

func TestMalFeedWorker_Work_SkippedFilesDoNotFailAndAreCounted(t *testing.T) {
	m := obs.New()
	w := &MalFeedWorker{
		querier: &fakeMalFeedQuerier{headSHA: "sha1", skipped: []osv.MalSkip{
			{Path: "osv/malicious/npm/a/MAL-1.json", Reason: osv.MalSkipInvalid},
			{Path: "osv/malicious/npm/b/MAL-2.json", Reason: osv.MalSkipInvalid},
			{Path: "osv/malicious/npm/c/MAL-3.json", Reason: osv.MalSkipNotFound},
		}},
		assets:   &fakePackageStore{},
		findings: &fakeFindingStore{},
		metrics:  m,
	}
	require.NoError(t, w.Work(t.Context(), &river.Job[RefreshMalFeedArgs]{}))
	got := map[string]float64{}
	for _, sample := range gatherMetric(t, m.Registry(), "graph_osv_malfeed_skipped_files_total") {
		got[labelValue(sample, "reason")] = sample.GetCounter().GetValue()
	}
	require.Equal(t, map[string]float64{osv.MalSkipInvalid: 2, osv.MalSkipNotFound: 1}, got)
}

func TestMalFeedWorker_Work_CreatesFindingForMatchedPackage(t *testing.T) {
	pkg := osv.Package{Ecosystem: "npm", Name: "keyv", Version: "6.0.0"}
	store := &fakeFindingStore{}
	w := &MalFeedWorker{
		querier: &fakeMalFeedQuerier{headSHA: "sha1", records: []osv.MalRecord{{
			Affected: []osv.Package{pkg},
			Vuln:     osv.Vuln{ID: "MAL-2026-11524", Summary: "Malicious code in keyv (npm)", Severity: finding.SeverityCritical},
		}}},
		assets: &fakePackageStore{assets: []asset.Asset{
			pkgAsset("pkg:npm/keyv@6.0.0", "npm", "keyv", "6.0.0"),
			{ID: "org/repo", Type: "github_repo"}, // not a package, never matched
		}},
		findings: store,
	}

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshMalFeedArgs]{}))
	require.Len(t, store.recorded, 1)
	got := store.recorded[0]
	require.Equal(t, "supply_chain", got.Source)
	require.Equal(t, "MAL-2026-11524", got.CheckID)
	require.Equal(t, finding.SeverityCritical, got.Severity, "MAL-* is critical by construction (resolveSeverity)")
	require.Equal(t, "pkg:npm/keyv@6.0.0", got.ResourceID)
}

// A newly published malicious-package advisory must match the installed
// version without another connector sync or per-package OSV query.
func TestNewMalFeedAdvisoryMatchesPreviouslyCleanInventory(t *testing.T) {
	affected := osv.Package{Ecosystem: "npm", Name: "fixture", Version: "1.0.0"}
	const purl = "pkg:npm/fixture@1.0.0"
	inventory := &fakePackageStore{assets: []asset.Asset{
		pkgAsset(purl, "npm", "fixture", "1.0.0"),
		pkgAsset("pkg:npm/fixture@1.0.1", "npm", "fixture", "1.0.1"),
	}}
	findings := &fakeFindingStore{}
	clean := &fakeOSVQuerier{}
	initial := &OSVWorker{assets: inventory, findings: findings, querier: clean}
	require.NoError(t, initial.Work(t.Context(), &river.Job[RefreshOSVArgs]{}))
	require.Len(t, clean.queried, 2)
	require.Empty(t, findings.recorded)

	feed := &fakeMalFeedQuerier{}
	refresh := &MalFeedWorker{assets: inventory, findings: findings, querier: feed}
	require.NoError(t, refresh.Work(t.Context(), &river.Job[RefreshMalFeedArgs]{}))
	require.Empty(t, findings.recorded)
	feed.records = []osv.MalRecord{{Affected: []osv.Package{affected}, Vuln: osv.Vuln{ID: "MAL-2099-1"}}}
	require.NoError(t, refresh.Work(t.Context(), &river.Job[RefreshMalFeedArgs]{}))
	require.Len(t, findings.recorded, 1)
	require.Equal(t, "MAL-2099-1", findings.recorded[0].CheckID)
	require.Equal(t, purl, findings.recorded[0].ResourceID)
	require.Len(t, clean.queried, 2)
}

func TestMalFeedWorker_Work_NoMatchIsNoop(t *testing.T) {
	store := &fakeFindingStore{}
	w := &MalFeedWorker{
		querier: &fakeMalFeedQuerier{headSHA: "sha1", records: []osv.MalRecord{{
			Affected: []osv.Package{{Ecosystem: "npm", Name: "keyv", Version: "6.0.0"}},
			Vuln:     osv.Vuln{ID: "MAL-2026-11524"},
		}}},
		assets: &fakePackageStore{assets: []asset.Asset{
			// A different version of the same package — no match.
			pkgAsset("pkg:npm/keyv@5.0.0", "npm", "keyv", "5.0.0"),
		}},
		findings: store,
	}

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshMalFeedArgs]{}))
	require.Empty(t, store.recorded)
}

// TestMalFeedWorker_Work_NoNewRecordsIsNotAnError mirrors refresh_osv's own
// "len(pkgs)==0 → return nil" posture (osv.go): FetchSince returning zero
// records (nothing new since the last watermark) must not fail the job and
// trip River retries against a healthy-but-quiet response.
func TestMalFeedWorker_Work_NoNewRecordsIsNotAnError(t *testing.T) {
	w := &MalFeedWorker{
		querier:  &fakeMalFeedQuerier{headSHA: "sha1", records: nil},
		assets:   &fakePackageStore{},
		findings: &fakeFindingStore{},
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshMalFeedArgs]{}))
}

func TestMalFeedWorker_Work_FetchError(t *testing.T) {
	w := &MalFeedWorker{
		querier:  &fakeMalFeedQuerier{err: errors.New("github unreachable")},
		assets:   &fakePackageStore{},
		findings: &fakeFindingStore{},
	}
	require.Error(t, w.Work(context.Background(), &river.Job[RefreshMalFeedArgs]{}))
}

// TestMalFeedWorker_Work_NeverResolvesFindings proves the two jobs'
// responsibilities stay partitioned as designed: this job only ever adds
// findings. An existing open supply_chain finding on a package the feed does
// NOT currently name must be left untouched — resolution stays owned entirely
// by refresh_osv's own reconcile pass (osv.go).
func TestMalFeedWorker_Work_NeverResolvesFindings(t *testing.T) {
	existingID := dbutil.DeterministicID("CVE-2021-23337", "pkg:npm/lodash@4.17.20")
	store := &fakeFindingStore{list: []finding.Finding{
		{ID: existingID, Source: "supply_chain", ResourceID: "pkg:npm/lodash@4.17.20", CheckID: "CVE-2021-23337"},
	}}
	w := &MalFeedWorker{
		querier: &fakeMalFeedQuerier{headSHA: "sha1", records: []osv.MalRecord{{
			Affected: []osv.Package{{Ecosystem: "npm", Name: "keyv", Version: "6.0.0"}},
			Vuln:     osv.Vuln{ID: "MAL-2026-11524"},
		}}},
		assets: &fakePackageStore{assets: []asset.Asset{
			pkgAsset("pkg:npm/lodash@4.17.20", "npm", "lodash", "4.17.20"),
		}},
		findings: store,
	}

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshMalFeedArgs]{}))
	require.Empty(t, store.resolved, "MalFeedWorker must never resolve a finding — that stays refresh_osv's job")
}

// TestMalFeedWorker_DuplicateWithRefreshOSVIsIdempotent proves the two jobs
// produce byte-identical finding IDs for the same advisory+purl — they share
// the exact supplyChainFinding helper, not two divergent ID schemes — so a
// package this job catches and the next refresh_osv run also confirms is an
// idempotent upsert, never a duplicate row.
func TestMalFeedWorker_DuplicateWithRefreshOSVIsIdempotent(t *testing.T) {
	pkg := osv.Package{Ecosystem: "npm", Name: "keyv", Version: "6.0.0"}
	purl := "pkg:npm/keyv@6.0.0"
	vuln := osv.Vuln{ID: "MAL-2026-11524"}

	malStore := &fakeFindingStore{}
	malW := &MalFeedWorker{
		querier:  &fakeMalFeedQuerier{headSHA: "sha1", records: []osv.MalRecord{{Affected: []osv.Package{pkg}, Vuln: vuln}}},
		assets:   &fakePackageStore{assets: []asset.Asset{pkgAsset(purl, "npm", "keyv", "6.0.0")}},
		findings: malStore,
	}
	require.NoError(t, malW.Work(context.Background(), &river.Job[RefreshMalFeedArgs]{}))
	require.Len(t, malStore.recorded, 1)

	osvStore := &fakeFindingStore{}
	osvW := &OSVWorker{
		querier:  &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{pkg: {vuln}}},
		assets:   &fakePackageStore{assets: []asset.Asset{pkgAsset(purl, "npm", "keyv", "6.0.0")}},
		findings: osvStore,
	}
	require.NoError(t, osvW.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Len(t, osvStore.recorded, 1)

	require.Equal(t, malStore.recorded[0].ID, osvStore.recorded[0].ID,
		"same advisory+purl must produce the same deterministic finding ID from both jobs")
}
