//go:build integration

package jobs

import (
	"context"
	"slices"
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

// repoStateCollector returns two repositories whose visibility the test flips,
// and one provider-native finding.
type repoStateCollector struct {
	firstID, secondID string
	firstPublic       *bool
	providerFindingID string
}

func (s repoStateCollector) Collect(context.Context, map[string]string) (collect.Result, error) {
	now := time.Now()
	repo := func(id string, public bool) asset.Asset {
		visibility := "private"
		if public {
			visibility = "public"
		}
		return asset.Asset{ID: id, Name: "repo", Type: "github_repo", Provider: asset.ProviderGitHub,
			Metadata: map[string]string{"visibility": visibility}, DiscoveredAt: now, LastSeen: now}
	}
	return collect.Result{
		Assets: []asset.Asset{repo(s.firstID, *s.firstPublic), repo(s.secondID, !*s.firstPublic)},
		Findings: []finding.Finding{{ID: s.providerFindingID, Source: "ghas_secrets", Type: "secret",
			Severity: finding.SeverityHigh, Title: "leaked token", ResourceID: s.firstID, DetectedAt: now}},
	}, nil
}

// unreadableObservationRepo fails the stored-version read of any chunk that
// holds failID while failing is set.
type unreadableObservationRepo struct {
	*finding.CHRepo
	failID  string
	failing *bool
}

func (r unreadableObservationRepo) StoredObservationsByIDs(ctx context.Context, ids, metadataKeys []string) (map[string]finding.StoredObservation, error) {
	if *r.failing && slices.Contains(ids, r.failID) {
		return nil, errChunkFailed
	}
	return r.CHRepo.StoredObservationsByIDs(ctx, ids, metadataKeys)
}

// A sync whose findings were only partly recorded is a failed sync. The chunk
// stored before the failure stays stored, but the sweep resolves nothing for
// its absence and does not advance the fingerprint, so the retry re-observes
// and re-decides everything.
func TestSyncWorker_FailedFindingChunkResolvesNothing(t *testing.T) {
	ctx := context.Background()

	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	connSvc := connector.NewService(connector.NewPGRepo(pool), cipher)

	suffix := time.Now().Format("150405.000000")
	firstID, secondID, providerID := "org/chunk-a-"+suffix, "org/chunk-b-"+suffix, "ghas_secrets:chunk:"+suffix
	created, err := connSvc.Create(ctx, connector.TypeGitHub, "it-chunk-"+suffix,
		map[string]string{"app_id": "1", "installation_id": "2", "private_key_pem": "k"}, "")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", created.ID)
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id IN (?, ?)", firstID, secondID)
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE resource_id IN (?, ?)", firstID, secondID)
	})

	firstPublic, failing := true, false
	registry := collect.NewRegistry()
	registry.Register(connector.TypeGitHub, repoStateCollector{firstID: firstID, secondID: secondID,
		firstPublic: &firstPublic, providerFindingID: providerID})
	findingSvc := finding.NewService(unreadableObservationRepo{CHRepo: finding.NewCHRepo(ch), failID: providerID, failing: &failing})
	w := &SyncWorker{connectors: connSvc, registry: registry, assets: asset.NewService(asset.NewCHRepo(ch)),
		findings: findingSvc, checks: checks.Default()}
	job := &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: created.ID}}

	firstFinding := dbutil.DeterministicID("github-public-repo", firstID)
	secondFinding := dbutil.DeterministicID("github-public-repo", secondID)
	stored := func(id string) (finding.Finding, bool) {
		got, err := findingSvc.ByIDs(ctx, []string{id})
		require.NoError(t, err)
		if len(got) == 0 {
			return finding.Finding{}, false
		}
		return got[0], true
	}

	require.NoError(t, w.Work(ctx, job))
	before, err := connSvc.Get(ctx, created.ID)
	require.NoError(t, err)
	require.NotEmpty(t, before.SyncFingerprint)
	open, ok := stored(firstFinding)
	require.True(t, ok)
	require.False(t, open.Resolved())

	// The first repository went private and the second public. The check
	// findings are recorded, then the provider chunk fails.
	firstPublic, failing = false, true
	require.ErrorIs(t, w.Work(ctx, job), errChunkFailed)

	after, err := connSvc.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, connector.SyncError, after.SyncStatus)
	require.Equal(t, before.SyncFingerprint, after.SyncFingerprint, "a failed sweep does not advance the fingerprint")
	_, ok = stored(secondFinding)
	require.True(t, ok, "the chunk recorded before the failure stays recorded")
	open, ok = stored(firstFinding)
	require.True(t, ok)
	require.False(t, open.Resolved(), "nothing is resolved for its absence from a sweep that was not recorded whole")

	// The retry records everything and only then concludes the fix.
	failing = false
	require.NoError(t, w.Work(ctx, job))
	retried, err := connSvc.Get(ctx, created.ID)
	require.NoError(t, err)
	require.NotEqual(t, before.SyncFingerprint, retried.SyncFingerprint)
	fixed, ok := stored(firstFinding)
	require.True(t, ok)
	require.True(t, fixed.Resolved())
}
