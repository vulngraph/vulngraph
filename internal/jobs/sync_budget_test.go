package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// blockingCollector reads one region, then waits for its context to end, as a
// collector stuck in a slow account does, and returns what it has.
type blockingCollector struct {
	err error
	// unaware: the collector returns at the deadline claiming a complete
	// sweep (nil error, Partial false), as one that does not watch its context.
	unaware bool
}

func (b blockingCollector) Collect(ctx context.Context, _ map[string]string) (collect.Result, error) {
	res := collect.Result{Assets: []asset.Asset{{ID: "sg-read", Type: "security_group", Region: "r1"}}}
	res.MarkComplete("r1/ec2:security-groups", []string{"security_group"}, 1)
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second): // a missing deadline fails the test instead of hanging it
	}
	res.ProvenCapabilities = []string{"sso_admin"}
	if b.unaware {
		return res, nil
	}
	res.Partial = true
	res.UnreadScopes = []string{"r2", "r3", "global services"}
	return res, b.err
}

// jobCtx is a job context whose deadline leaves exactly the write reserve plus
// collect for collection.
func jobCtx(t *testing.T, window time.Duration) (context.Context, time.Time) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), syncWriteReserve+window)
	t.Cleanup(cancel)
	return ctx, collectionDeadline(ctx, time.Now())
}

func TestCollectionDeadline_LeavesWriteReserve(t *testing.T) {
	now := time.Now()
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(syncJobTimeout))
	defer cancel()
	assert.Equal(t, now.Add(syncJobTimeout-syncWriteReserve), collectionDeadline(ctx, now))
	assert.Equal(t, now.Add(syncJobTimeout-syncWriteReserve), collectionDeadline(t.Context(), now),
		"a context with no deadline is measured from now, not from an assumed job start")
}

// A job deadline shorter than the write reserve must still leave collection
// time; otherwise every sweep is cut, partial, and never counts as unchanged.
func TestCollectionDeadline_ShortDeadlineStillCollects(t *testing.T) {
	now := time.Now()
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(time.Minute))
	defer cancel()
	got := collectionDeadline(ctx, now)
	assert.True(t, got.After(now), "collection must get time before a short deadline")
	assert.Equal(t, now.Add(40*time.Second), got, "a third of the remaining time is kept for writes")
}

// The write phase must still have its whole reserve after collection ran into
// its deadline, and what was collected must be kept, flagged partial.
func TestCollectWithinBudget_DeadlineLeavesWritePhaseItsBudget(t *testing.T) {
	ctx, deadline := jobCtx(t, 50*time.Millisecond)
	var phases syncPhases
	var recorded recordedFindings

	res, _, note, err := collectWithinBudget(ctx, deadline, &phases, blockingCollector{}, nil, &recorded, nil, nil, "conn")

	require.NoError(t, err)
	require.NoError(t, ctx.Err(), "the job context must outlive collection")
	remaining := time.Until(mustDeadline(t, ctx))
	assert.GreaterOrEqual(t, remaining, syncWriteReserve-time.Second, "write phase budget")
	assert.True(t, res.Partial, "a deadline-cut collection must not claim completeness")
	require.Len(t, res.Assets, 1, "what was collected is kept")
	assert.Contains(t, note, "collection exceeded its time budget")
	assert.Contains(t, note, "3 scopes not read: r2, r3, global services")
	assert.GreaterOrEqual(t, phases.collect, 50*time.Millisecond-time.Millisecond)
}

// A cut-off collection retires nothing outside the scope it finished: the
// partial flag stops reconciliation outright, and even the scope gate alone
// offers only assets of the region that completed.
func TestCollectWithinBudget_NothingOutsideCollectedScopeIsRetirable(t *testing.T) {
	ctx, deadline := jobCtx(t, 20*time.Millisecond)
	var recorded recordedFindings
	res, _, _, err := collectWithinBudget(ctx, deadline, &syncPhases{}, blockingCollector{}, nil, &recorded, nil, nil, "conn")
	require.NoError(t, err)
	require.True(t, res.Partial, "Work skips deletion reconciliation on a partial result")

	stored := map[string]connector.StoredAssetHash{
		"sg-gone-in-r1": {AssetType: "security_group", Region: "r1"},
		"sg-unread-r2":  {AssetType: "security_group", Region: "r2"},
	}
	decision := findDeletedAssets(stored, res.Assets, coveredScopes(res.CompletedEnumerations))
	assert.NotContains(t, decision.Candidates, "sg-unread-r2")
}

func TestCollectWithinBudget_CutWithErrorFailsNamingTheBudget(t *testing.T) {
	ctx, deadline := jobCtx(t, 20*time.Millisecond)
	var recorded recordedFindings
	boom := errors.New("context deadline exceeded")

	res, _, note, err := collectWithinBudget(ctx, deadline, &syncPhases{}, blockingCollector{err: boom}, nil, &recorded, nil, nil, "conn")

	require.ErrorIs(t, err, errCollectionBudget)
	require.ErrorIs(t, err, boom)
	assert.Empty(t, res.Assets, "a failed collection writes nothing")
	assert.Equal(t, []string{"sso_admin"}, res.ProvenCapabilities, "what the sweep proved survives the failure")
	assert.Empty(t, note)
}

func TestCollectWithinBudget_JobCancellationIsNotABudgetCut(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	deadline := time.Now().Add(time.Hour)
	time.AfterFunc(20*time.Millisecond, cancel)
	var recorded recordedFindings

	_, _, note, err := collectWithinBudget(ctx, deadline, &syncPhases{}, blockingCollector{err: context.Canceled}, nil, &recorded, nil, nil, "conn")

	require.ErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, errCollectionBudget)
	assert.Empty(t, note)
}

func TestBudgetNote(t *testing.T) {
	tests := []struct {
		name   string
		unread []string
		want   string
	}{
		{"none named", nil, "collection exceeded its time budget (20m0s); the inventory is incomplete"},
		{"few", []string{"a", "b"}, "collection exceeded its time budget (20m0s); 2 scopes not read: a, b"},
		{"many", []string{"a", "b", "c", "d", "e", "f", "g"}, "collection exceeded its time budget (20m0s); 7 scopes not read: a, b, c, d, e, ..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, budgetNote(20*time.Minute, tt.unread))
		})
	}
}

func TestSyncNote(t *testing.T) {
	budget := "collection exceeded its time budget (20m0s)"
	tests := []struct {
		name    string
		budget  string
		reasons []string
		want    string
	}{
		{"nothing to explain", "", nil, ""},
		{"budget only", budget, nil, budget},
		{"collector reasons only", "", []string{"GitHub App lacks Code scanning alerts: read"}, "GitHub App lacks Code scanning alerts: read"},
		{"both, budget first", budget, []string{"a", "b"}, budget + "; a; b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, syncNote(tt.budget, tt.reasons))
		})
	}
}

func TestRecordSyncNoted_CarriesThePartialReason(t *testing.T) {
	rec := &fakeSyncRecorder{}
	require.NoError(t, recordSyncNoted(t.Context(), rec, "conn", nil, "collection exceeded its time budget (20m0s)", false, true))
	assert.Equal(t, "collection exceeded its time budget (20m0s)", rec.note)
	assert.True(t, rec.partial)
}

func mustDeadline(t *testing.T, ctx context.Context) time.Time {
	t.Helper()
	d, ok := ctx.Deadline()
	require.True(t, ok)
	return d
}

// A collector that does not watch its context returns at the deadline with a
// nil error and Partial false. The sync must not take that for a complete sweep.
func TestCollectWithinBudget_UnawareCollectorCutAtDeadlineIsForcedPartial(t *testing.T) {
	ctx, deadline := jobCtx(t, 20*time.Millisecond)
	var recorded recordedFindings

	res, _, note, err := collectWithinBudget(ctx, deadline, &syncPhases{}, blockingCollector{unaware: true}, nil, &recorded, nil, nil, "conn")

	require.NoError(t, err)
	assert.True(t, res.Partial, "a deadline-cut collection is never complete, whatever the collector claims")
	assert.Contains(t, note, "the inventory is incomplete")
}

// delStore records every write deletion reconciliation could make.
type delStore struct {
	observed [][]string
	recorded []string
	deleted  []string
}

func (d *delStore) ObserveDeletionCandidates(_ context.Context, _ string, ids []string, _, _ time.Time, _ int) ([]string, error) {
	d.observed = append(d.observed, ids)
	return ids, nil
}

func (d *delStore) RecordAssetDeletions(_ context.Context, _ string, ids []string, _ time.Time) ([]string, error) {
	d.recorded = append(d.recorded, ids...)
	return ids, nil
}

func (d *delStore) DeleteAssetHashes(_ context.Context, _ string, ids []string) error {
	d.deleted = append(d.deleted, ids...)
	return nil
}

type resolveRecorder struct{ resolved int }

func (r *resolveRecorder) ByResourceIDs(context.Context, []string) ([]finding.Finding, error) {
	return []finding.Finding{{ID: "f1"}}, nil
}

func (r *resolveRecorder) Resolve(_ context.Context, fs []finding.Finding, _ finding.ResolutionReason) error {
	r.resolved += len(fs)
	return nil
}

// A partial result must not delete or resolve anything, even for an asset in a
// region whose scope completed; the same sweep complete deletes it.
func TestReconcileDeletions_PartialResultRetiresNothing(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{
		"sg-gone": {AssetType: "security_group", Region: "r1"},
	}
	res := collect.Result{}
	res.MarkComplete("r1/ec2:security-groups", []string{"security_group"}, 0)

	for _, tc := range []struct {
		name    string
		partial bool
		retired bool
	}{{"partial", true, false}, {"complete", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			res.Partial = tc.partial
			store, findings := &delStore{}, &resolveRecorder{}

			out := reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)

			assert.Equal(t, tc.retired, len(store.recorded) > 0 && len(store.deleted) > 0)
			assert.Equal(t, tc.retired, findings.resolved > 0)
			assert.True(t, out.known)
			for _, ids := range store.observed {
				assert.Equal(t, tc.retired, len(ids) > 0, "a partial sweep offers no deletion candidate for confirmation")
			}
		})
	}
}

// A budget cut holds the backfill; a sweep that is merely partial (a permission
// gap) is not a cut and still completes it.
func TestBackfilledChecksFP(t *testing.T) {
	assert.Equal(t, "old", backfilledChecksFP("old", "new", true), "a budget cut leaves the backfill pending")
	assert.Equal(t, "new", backfilledChecksFP("old", "new", false), "a permission-gap partial sweep still completes it")
}

func TestRecheckedDay(t *testing.T) {
	assert.Equal(t, "2026-12-22", recheckedDay("2026-12-22", "2026-12-23", true), "a budget cut leaves the day's re-check pending")
	assert.Equal(t, "2026-12-23", recheckedDay("2026-12-22", "2026-12-23", false), "a permission-gap partial sweep still advances the day")
}

// Only a collection that hit its deadline reports a note; the sync keys the
// backfill and re-check holds on it, so a plain partial result must not.
func TestCollectWithinBudget_OnlyADeadlineCutCarriesANote(t *testing.T) {
	ctx, deadline := jobCtx(t, time.Minute)
	var recorded recordedFindings

	res, _, note, err := collectWithinBudget(ctx, deadline, &syncPhases{}, partialCollector{}, nil, &recorded, nil, nil, "conn")

	require.NoError(t, err)
	assert.True(t, res.Partial)
	assert.Empty(t, note, "a permission-gap partial result is not a budget cut")
}

// partialCollector returns promptly with a result partial for a non-deadline reason.
type partialCollector struct{}

func (partialCollector) Collect(context.Context, map[string]string) (collect.Result, error) {
	return collect.Result{Partial: true}, nil
}

// fakeUnreadStore is the connector service's unread-scope store.
type fakeUnreadStore struct {
	stored          map[string][]string
	writes          int
	readErr, setErr error
}

func (f *fakeUnreadStore) UnreadScopes(_ context.Context, id string) ([]string, error) {
	return f.stored[id], f.readErr
}

func (f *fakeUnreadStore) RecordUnreadScopes(_ context.Context, id string, scopes []string, _ time.Time) error {
	f.writes++
	if f.setErr != nil {
		return f.setErr
	}
	if f.stored == nil {
		f.stored = map[string][]string{}
	}
	f.stored[id] = scopes
	return nil
}

// The scopes one sweep leaves unread reach the next sweep's cfg in order, and a
// sweep that reads everything clears them.
func TestUnreadScopes_CarryToTheNextSweep(t *testing.T) {
	ctx := t.Context()
	store := &fakeUnreadStore{}
	base := map[string]string{"region": "eu-west-1"}

	cfg := withUnreadScopes(ctx, store, "conn", base)
	assert.NotContains(t, cfg, collect.UnreadScopesConfigKey, "nothing stored, nothing handed on")
	recordUnreadScopes(ctx, store, "conn", cfg, nil)
	assert.Zero(t, store.writes, "a sweep that read everything after one that did writes nothing")

	recordUnreadScopes(ctx, store, "conn", cfg, []string{"sa-east-1", "global services", "me-south-1"})
	cfg = withUnreadScopes(ctx, store, "conn", base)
	assert.Equal(t, "sa-east-1,global services,me-south-1", cfg[collect.UnreadScopesConfigKey])
	assert.NotContains(t, base, collect.UnreadScopesConfigKey, "the connector's own config map is never written")
	assert.Equal(t, "eu-west-1", cfg["region"])
	assert.NotContains(t, withUnreadScopes(ctx, store, "other", base), collect.UnreadScopesConfigKey,
		"one connector's unread scopes never reorder another's sweep")

	recordUnreadScopes(ctx, store, "conn", cfg, nil)
	assert.Empty(t, store.stored["conn"], "a sweep that read everything clears the list")
	assert.Equal(t, 2, store.writes)
}

// A store that cannot be read or written costs only the order: the sweep runs
// in its plain order and nothing fails.
func TestUnreadScopes_StoreFailuresFallBackToThePlainOrder(t *testing.T) {
	ctx := t.Context()
	base := map[string]string{"region": "eu-west-1"}
	assert.Equal(t, base, withUnreadScopes(ctx, &fakeUnreadStore{readErr: errors.New("connection refused")}, "conn", base))

	store := &fakeUnreadStore{setErr: errors.New("connection refused")}
	recordUnreadScopes(ctx, store, "conn", base, []string{"r1"})
	assert.Equal(t, 1, store.writes)
}
