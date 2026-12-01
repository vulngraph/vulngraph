//go:build integration

package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// wholeResultOnly hides a collector's stream, so the sync worker takes every
// finding in one Result, as it does from a collector that does not stream.
type wholeResultOnly struct{ collector collect.Collector }

func (w wholeResultOnly) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	return w.collector.Collect(ctx, cfg)
}

var errStreamCollectorFailed = errors.New("listing failed part-way")

// streamSweep is what the next collection of a streamRepoCollector returns.
type streamSweep struct {
	public bool
	// severity is the first provider finding's.
	severity finding.Severity
	// extra lists one more provider finding, ahead of the others.
	extra bool
	// failAfter, when positive, fails the collection once that many batches
	// were emitted.
	failAfter int
}

// streamRepoCollector returns one repository and five provider findings on it,
// streamed two at a time. tag keeps its ids apart from another instance's.
type streamRepoCollector struct {
	tag   string
	sweep *streamSweep
}

func (c streamRepoCollector) assetID() string { return "org/stream-" + c.tag }

func (c streamRepoCollector) findingID(name string) string {
	return "ghas_secrets:stream:" + c.tag + ":" + name
}

func (c streamRepoCollector) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	return collect.CollectAll(ctx, c, cfg)
}

func (c streamRepoCollector) CollectStream(_ context.Context, _ map[string]string, emit func([]finding.Finding) error) (collect.Result, error) {
	now := time.Now()
	names := []string{"0", "1", "2", "3", "4"}
	if c.sweep.extra {
		names = append([]string{"extra"}, names...)
	}
	emitted := 0
	for start := 0; start < len(names); start += 2 {
		if c.sweep.failAfter > 0 && emitted == c.sweep.failAfter {
			return collect.Result{}, errStreamCollectorFailed
		}
		var batch []finding.Finding
		for _, name := range names[start:min(start+2, len(names))] {
			severity := finding.SeverityHigh
			if name == "0" {
				severity = c.sweep.severity
			}
			batch = append(batch, finding.Finding{ID: c.findingID(name), Source: "ghas_secrets", Type: "secret",
				Severity: severity, Title: "leaked token " + name, ResourceID: c.assetID(), DetectedAt: now})
		}
		if err := emit(batch); err != nil {
			return collect.Result{}, err
		}
		emitted++
	}
	visibility := "private"
	if c.sweep.public {
		visibility = "public"
	}
	return collect.Result{Assets: []asset.Asset{{ID: c.assetID(), Name: "repo", Type: "github_repo", Provider: asset.ProviderGitHub,
		Metadata: map[string]string{"visibility": visibility}, DiscoveredAt: now, LastSeen: now}}}, nil
}

// streamSyncFixture is a sync worker over the real stores with one connector
// per registered collector.
type streamSyncFixture struct {
	ctx      context.Context
	conns    *connector.Service
	findings *finding.Service
	assets   *asset.Service
}

func newStreamSyncFixture(t *testing.T, repo func(*finding.CHRepo) finding.Repo) (streamSyncFixture, func(name string, c collect.Collector, resources ...string) (*SyncWorker, *river.Job[SyncConnectorArgs])) {
	t.Helper()
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)

	fx := streamSyncFixture{ctx: ctx, conns: connector.NewService(connector.NewPGRepo(pool), cipher),
		findings: finding.NewService(repo(finding.NewCHRepo(ch))), assets: asset.NewService(asset.NewCHRepo(ch))}
	return fx, func(name string, c collect.Collector, resources ...string) (*SyncWorker, *river.Job[SyncConnectorArgs]) {
		created, err := fx.conns.Create(ctx, connector.TypeGitHub, name,
			map[string]string{"app_id": "1", "installation_id": "2", "private_key_pem": "k"}, "")
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", created.ID)
			_, _ = pool.Exec(ctx, "DELETE FROM asset_deletions WHERE asset_id = ANY($1)", resources)
			for _, id := range resources {
				_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id = ?", id)
				_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE resource_id = ?", id)
			}
		})
		registry := collect.NewRegistry()
		registry.Register(connector.TypeGitHub, c)
		w := &SyncWorker{connectors: fx.conns, registry: registry, assets: fx.assets, findings: fx.findings, checks: checks.Default()}
		return w, &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: created.ID}}
	}
}

func plainFindingRepo(r *finding.CHRepo) finding.Repo { return r }

func (fx streamSyncFixture) stored(t *testing.T, id string) (finding.Finding, bool) {
	t.Helper()
	got, err := fx.findings.ByIDs(fx.ctx, []string{id})
	require.NoError(t, err)
	if len(got) == 0 {
		return finding.Finding{}, false
	}
	return got[0], true
}

// storedFindingShape is what a stored finding says, without the ids and stamps
// that differ between two connectors observing the same thing.
type storedFindingShape struct {
	ID, Source, Type, CheckID, Title, ResourceID string
	Severity                                     finding.Severity
	Resolved, OwnProvenance                      bool
}

func (fx streamSyncFixture) shapes(t *testing.T, c streamRepoCollector, connectorID string) []storedFindingShape {
	t.Helper()
	rows, err := fx.findings.ByResourceIDs(fx.ctx, []string{c.assetID()})
	require.NoError(t, err)
	out := make([]storedFindingShape, len(rows))
	for i, f := range rows {
		id := strings.ReplaceAll(f.ID, c.tag, "")
		if f.CheckID != "" {
			id = f.CheckID // a check finding's id is a hash of its resource
		}
		provenance, stamped := f.Metadata[finding.ProvenanceConnectorKey]
		out[i] = storedFindingShape{ID: id, Source: f.Source, Type: f.Type, CheckID: f.CheckID, Title: strings.ReplaceAll(f.Title, c.tag, ""),
			ResourceID: strings.ReplaceAll(f.ResourceID, c.tag, ""), Severity: f.Severity, Resolved: f.Resolved(),
			OwnProvenance: !stamped || provenance == connectorID}
	}
	return out
}

// A collector that streams its findings leaves the same findings stored as the
// same collector returning them in one Result: on a first sync, on a sweep
// that changed nothing, and on one that changed the asset and a finding.
func TestSyncWorker_StreamedCollectionStoresWhatAWholeResultStores(t *testing.T) {
	fx, connect := newStreamSyncFixture(t, plainFindingRepo)
	suffix := time.Now().Format("150405.000000")
	sweep := &streamSweep{public: true, severity: finding.SeverityHigh}
	streamed := streamRepoCollector{tag: "s-" + suffix, sweep: sweep}
	whole := streamRepoCollector{tag: "w-" + suffix, sweep: sweep}
	streamWorker, streamJob := connect("it-stream-"+suffix, streamed, streamed.assetID())
	wholeWorker, wholeJob := connect("it-whole-"+suffix, wholeResultOnly{collector: whole}, whole.assetID())

	for _, step := range []struct {
		name   string
		change func()
	}{
		{"first sync", func() {}},
		{"nothing changed", func() {}},
		{"the asset and a finding changed", func() { sweep.public, sweep.severity, sweep.extra = false, finding.SeverityCritical, true }},
	} {
		step.change()
		require.NoError(t, streamWorker.Work(fx.ctx, streamJob), step.name)
		require.NoError(t, wholeWorker.Work(fx.ctx, wholeJob), step.name)

		want := fx.shapes(t, whole, wholeJob.Args.ConnectorID)
		require.NotEmpty(t, want, step.name)
		require.ElementsMatch(t, want, fx.shapes(t, streamed, streamJob.Args.ConnectorID), step.name)
		for _, f := range want {
			require.True(t, f.OwnProvenance, "%s: %s is stamped with another connector", step.name, f.ID)
		}
		for _, id := range []string{streamJob.Args.ConnectorID, wholeJob.Args.ConnectorID} {
			c, err := fx.conns.Get(fx.ctx, id)
			require.NoError(t, err)
			require.Equal(t, connector.SyncOK, c.SyncStatus, step.name)
			require.NotEmpty(t, c.SyncFingerprint, step.name)
		}
	}
	severe, ok := fx.stored(t, streamed.findingID("0"))
	require.True(t, ok)
	require.Equal(t, finding.SeverityCritical, severe.Severity)
	_, ok = fx.stored(t, streamed.findingID("extra"))
	require.True(t, ok)
}

// A streamed collection that fails has already stored some of its findings.
// They stay stored, but the sync is a failed one: it resolves nothing for its
// absence and does not advance the fingerprint, so the retry re-observes and
// re-decides everything.
func TestSyncWorker_FailedStreamResolvesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		// fail makes the next collection fail after its first batch is stored.
		fail func(sweep *streamSweep, unreadable *bool)
		want error
	}{
		{"a batch cannot be recorded", func(_ *streamSweep, unreadable *bool) { *unreadable = true }, errChunkFailed},
		{"the collector fails after a batch", func(sweep *streamSweep, _ *bool) { sweep.failAfter = 1 }, errStreamCollectorFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suffix := time.Now().Format("150405.000000")
			sweep := &streamSweep{public: true, severity: finding.SeverityHigh}
			collector := streamRepoCollector{tag: suffix, sweep: sweep}
			unreadable := false
			fx, connect := newStreamSyncFixture(t, func(r *finding.CHRepo) finding.Repo {
				// With the extra finding listed, "1" is in the second batch.
				return unreadableObservationRepo{CHRepo: r, failID: collector.findingID("1"), failing: &unreadable}
			})
			w, job := connect("it-stream-fail-"+suffix, collector, collector.assetID())
			checkFinding := dbutil.DeterministicID("github-public-repo", collector.assetID())

			require.NoError(t, w.Work(fx.ctx, job))
			before, err := fx.conns.Get(fx.ctx, job.Args.ConnectorID)
			require.NoError(t, err)
			require.NotEmpty(t, before.SyncFingerprint)
			open, ok := fx.stored(t, checkFinding)
			require.True(t, ok)
			require.False(t, open.Resolved())

			// The repository went private, which fixes the check finding, and a
			// new provider finding leads the listing.
			sweep.public, sweep.extra = false, true
			tc.fail(sweep, &unreadable)
			require.ErrorIs(t, w.Work(fx.ctx, job), tc.want)

			after, err := fx.conns.Get(fx.ctx, job.Args.ConnectorID)
			require.NoError(t, err)
			require.Equal(t, connector.SyncError, after.SyncStatus)
			require.Equal(t, before.SyncFingerprint, after.SyncFingerprint, "a failed sweep does not advance the fingerprint")
			_, ok = fx.stored(t, collector.findingID("extra"))
			require.True(t, ok, "the batch streamed before the failure stays recorded")
			open, ok = fx.stored(t, checkFinding)
			require.True(t, ok)
			require.False(t, open.Resolved(), "nothing is resolved for its absence from a sweep that failed")
			for _, name := range []string{"0", "1", "2", "3", "4"} {
				f, ok := fx.stored(t, collector.findingID(name))
				require.True(t, ok)
				require.False(t, f.Resolved(), "provider finding %s", name)
			}

			// The retry records everything and only then concludes the fix.
			sweep.failAfter, unreadable = 0, false
			require.NoError(t, w.Work(fx.ctx, job))
			retried, err := fx.conns.Get(fx.ctx, job.Args.ConnectorID)
			require.NoError(t, err)
			require.NotEqual(t, before.SyncFingerprint, retried.SyncFingerprint)
			fixed, ok := fx.stored(t, checkFinding)
			require.True(t, ok)
			require.True(t, fixed.Resolved())
		})
	}
}

// streamedInstances is scriptedCollector with one provider finding streamed
// per listed instance.
type streamedInstances struct{ scriptedCollector }

func (s streamedInstances) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	return collect.CollectAll(ctx, s, cfg)
}

func (s streamedInstances) CollectStream(ctx context.Context, cfg map[string]string, emit func([]finding.Finding) error) (collect.Result, error) {
	res, err := s.scriptedCollector.Collect(ctx, cfg)
	if err != nil {
		return collect.Result{}, err
	}
	for _, a := range res.Assets {
		if err := emit([]finding.Finding{{ID: instanceFindingID(a.ID), Source: "ghas_secrets", Type: "secret",
			Severity: finding.SeverityHigh, Title: "leaked token", ResourceID: a.ID, DetectedAt: a.LastSeen}}); err != nil {
			return collect.Result{}, err
		}
	}
	return res, nil
}

func instanceFindingID(instance string) string {
	return fmt.Sprintf("ghas_secrets:instance:%s", instance)
}

// Findings are stored before Result.Partial is known, and Partial still gates
// what the sweep may conclude from absence: an instance a partial sweep missed
// is not recorded as deleted and its finding stays open.
func TestSyncWorker_PartialStreamedSweepRecordsNoDeletion(t *testing.T) {
	fx, connect := newStreamSyncFixture(t, plainFindingRepo)
	suffix := time.Now().Format("150405.000000")
	keep, missed, added := "i-stream-keep-"+suffix, "i-stream-missed-"+suffix, "i-stream-added-"+suffix
	n := 0
	w, job := connect("it-stream-partial-"+suffix, streamedInstances{scriptedCollector{n: &n, sweeps: []scriptedSweep{
		{ids: []string{keep, missed}, complete: true},
		{ids: []string{keep}, complete: true, partial: true},
		{ids: []string{keep, added}, complete: true},
	}}}, keep, missed, added)

	require.NoError(t, w.Work(fx.ctx, job))
	require.NoError(t, w.Work(fx.ctx, job))
	got, err := fx.conns.AssetDeletions(fx.ctx, []string{keep, missed})
	require.NoError(t, err)
	require.NotContains(t, got, missed, "a partial sweep proves no deletion")
	open, ok := fx.stored(t, instanceFindingID(missed))
	require.True(t, ok)
	require.False(t, open.Resolved(), "a finding on an instance a partial sweep missed stays open")

	require.NoError(t, w.Work(fx.ctx, job))
	got, err = fx.conns.AssetDeletions(fx.ctx, []string{keep, missed})
	require.NoError(t, err)
	require.Contains(t, got, missed, "a complete, covered sweep's deletion is recorded")
	require.NotContains(t, got, keep)
}
