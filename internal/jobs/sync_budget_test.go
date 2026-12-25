package jobs

import (
	"context"
	"errors"
	"strings"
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
	// Collection starts a little after the 50 ms deadline is set, so it runs
	// for less than the whole window; on a busy runner noticeably less. It
	// must have run until the deadline cut it, not returned at once.
	assert.Greater(t, phases.collect, 10*time.Millisecond, "collection ran until the deadline cut it")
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
		{"every region named", []string{"a", "b", "c", "d", "e", "f", "g"}, "collection exceeded its time budget (20m0s); 7 scopes not read: a, b, c, d, e, f, g"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, budgetNote(20*time.Minute, tt.unread))
		})
	}

	// Past the bound the count of the rest is stated, never an opaque "...".
	many := make([]string, maxUnreadNamed+3)
	for i := range many {
		many[i] = "r"
	}
	note := budgetNote(20*time.Minute, many)
	assert.True(t, strings.HasSuffix(note, ", and 3 more"), note)
	assert.NotContains(t, note, "...")
}

// The budget note explains the deadline: a scope unread because its
// endpoints could not be reached has a note of its own.
func TestCutScopes_LeaveTheUnreachableToTheirOwnNote(t *testing.T) {
	res := collect.Result{UnreadScopes: []string{"me-south-1", "eu-west-1", globalScope}, UnreachableScopes: []string{"me-south-1"}}
	assert.Equal(t, []string{"eu-west-1", globalScope}, cutScopes(res))
	assert.Empty(t, cutScopes(collect.Result{}))
}

const globalScope = "global services"

func TestSyncNote(t *testing.T) {
	budget := "collection exceeded its time budget (20m0s)"
	tests := []struct {
		name    string
		budget  string
		reasons []string
		more    string
		want    string
	}{
		{"nothing to explain", "", nil, "", ""},
		{"budget only", budget, nil, "", budget},
		{"collector reasons only", "", []string{"GitHub App lacks Code scanning alerts: read"}, "", "GitHub App lacks Code scanning alerts: read"},
		{"both, budget first", budget, []string{"a", "b"}, "", budget + "; a; b"},
		{"the sync's own unread evidence only", "", nil, "scps unread", "scps unread"},
		{"all three, the sync's own last", budget, []string{"a"}, "scps unread", budget + "; a; scps unread"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, syncNote(tt.budget, tt.reasons, tt.more))
		})
	}
}

func TestRecordSyncNoted_CarriesThePartialReason(t *testing.T) {
	rec := &fakeSyncRecorder{}
	require.NoError(t, recordSyncNoted(t.Context(), rec, "conn", nil, "collection exceeded its time budget (20m0s)", false, true, connector.PartialCauseBudget))
	assert.Equal(t, connector.PartialCauseBudget, rec.cause)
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
	assert.True(t, res.BudgetOnly, "the deadline is the only cause the collector did not report")
}

// A budget explains a partial sync only with progress: some scope read in
// full and no unread scope, an unreachable region included, left behind for
// longer than the stale window. A region unreachable within the window is
// named as its own cause.
func TestSyncPartialCause(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	recent, old := now.Add(-2*time.Hour), now.Add(-48*time.Hour)
	reads := scopeReadTimes{known: true, at: map[string]time.Time{"org/a": recent, "org/b": recent, "org/stuck": old, "org/oldest": old.Add(-time.Hour)}}
	budget := func(read, unread []string) collect.Result {
		return collect.Result{Partial: true, BudgetOnly: true, ReadScopes: read, UnreadScopes: unread}
	}
	unreachable := func(region string) collect.Result {
		res := budget([]string{"eu-west-1"}, []string{region})
		res.UnreachableScopes = []string{region}
		return res
	}
	for _, tc := range []struct {
		name       string
		res        collect.Result
		onlyBudget bool
		created    time.Time
		want       connector.PartialCause
	}{
		{"read some, the rest recently read", budget([]string{"org/a"}, []string{"org/b"}), true, old, connector.PartialCauseBudget},
		{"read all, a read budget deferred SBOMs", budget([]string{"org/a", "org/b"}, nil), true, old, connector.PartialCauseBudget},
		{"read nothing is no progress", budget(nil, []string{"org/a"}), true, old, ""},
		// A budget alone, coverage behind the window, and the sweep read the
		// head of its order: a backlog the next sweeps read, not a gap.
		{"a backlog read from its head", budget([]string{"org/oldest"}, []string{"org/stuck"}), true, old, connector.PartialCauseBacklog},
		// The head itself left unread past the window: stuck, a gap.
		{"an unread scope left behind past the window", budget([]string{"org/a"}, []string{"org/stuck"}), true, old, ""},
		{"a never-read scope on an old connector", budget([]string{"org/a"}, []string{"org/new"}), true, old, ""},
		{"a backlog with nothing read is no progress", budget(nil, []string{"org/new"}), true, old, ""},
		// The head of the order (org/stuck, read longest ago) stayed unread
		// while newer scopes were read: more sweeps will not reach it.
		{"the head of the order stuck past the window is a gap", budget([]string{"org/a"}, []string{"org/stuck", "org/b"}), true, old, ""},
		{"a never-read scope on a new connector", budget([]string{"org/a"}, []string{"org/new"}), true, recent, connector.PartialCauseBudget},
		{"the collector named a gap", collect.Result{Partial: true, ReadScopes: []string{"org/a"}}, true, old, ""},
		{"the sync added a cause (CIEM)", budget([]string{"org/a"}, nil), false, old, ""},
		{"a region unreachable since a recent full read", unreachable("org/a"), true, old, connector.PartialCauseUnreachable},
		{"a region unreachable past the window is a gap", unreachable("org/stuck"), true, old, ""},
		{"a region never read, on an old connector", unreachable("me-south-1"), true, old, ""},
		{"a backlog beside a region unreachable past the window is a gap", func() collect.Result {
			res := budget([]string{"eu-west-1"}, []string{"org/new", "me-south-1"})
			res.UnreachableScopes = []string{"me-south-1"}
			return res
		}(), true, old, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, syncPartialCause(tc.res, tc.onlyBudget, reads, tc.created, now))
		})
	}
	t.Run("a never-read backlog read from its head is a backlog", func(t *testing.T) {
		never := scopeReadTimes{known: true, at: map[string]time.Time{}}
		assert.Equal(t, connector.PartialCauseBacklog,
			syncPartialCause(budget([]string{"org/r1", "org/r2"}, []string{"org/r3", "org/r4"}), true, never, old, now))
	})
	t.Run("read times that could not be loaded leave the age unknown, not stale", func(t *testing.T) {
		unknown := scopeReadTimes{}
		assert.Empty(t, syncPartialCause(budget([]string{"org/a"}, []string{"org/b"}), true, unknown, recent, now),
			"an unread part of unknown age is not progress")
		assert.Equal(t, connector.PartialCauseBudget, syncPartialCause(budget([]string{"org/a"}, nil), true, unknown, old, now),
			"with nothing left unread no age is needed")
	})
}

// One repository too big for the budget stays at the head of the order: the
// note names it, says further syncs will not read it, and is empty for a
// backlog read from its head.
func TestStuckNote(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	stale := now.Add(-72 * time.Hour)
	reads := scopeReadTimes{known: true, at: map[string]time.Time{"org/huge": stale, "org/a": now.Add(-time.Hour)}}
	res := collect.Result{Partial: true, BudgetOnly: true, ReadScopes: []string{"org/a"}, UnreadScopes: []string{"org/huge"}}
	note := stuckNote(res, reads, now.Add(-30*24*time.Hour), now)
	assert.Contains(t, note, "org/huge not read in full since "+stale.Format(time.RFC3339))
	assert.Contains(t, note, "further syncs will not read them")

	never := scopeReadTimes{known: true, at: map[string]time.Time{}}
	backlog := collect.Result{Partial: true, BudgetOnly: true, ReadScopes: []string{"org/r1"}, UnreadScopes: []string{"org/r2"}}
	assert.Empty(t, stuckNote(backlog, never, now.Add(-30*24*time.Hour), now), "a backlog read from its head is not stuck")
	assert.Empty(t, stuckNote(res, scopeReadTimes{}, now.Add(-30*24*time.Hour), now), "unknown read times decide nothing")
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

// A partial sweep retires only what a scope read in full shows gone, and only
// for a family whose claim stands on its own region's error handling (AWS): a
// karpenter node gone from a region whose instance listing completed is
// retired even while another region or service made the sweep partial, and a
// node in a region that was not read keeps its row. A family that may lean on
// the whole sweep (GitHub) retires nothing on a partial sweep.
func TestReconcileDeletions_PartialSweepRetiresOnlyScopesReadInFull(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{
		"i-gone":      {AssetType: "ec2_instance", Region: "r1"},
		"vol-gone":    {AssetType: "ebs_volume", Region: "r1"},
		"i-unread":    {AssetType: "ec2_instance", Region: "r2"},
		"repo-absent": {AssetType: "github_repo", Region: ""},
	}
	res := collect.Result{Partial: true}
	res.MarkComplete("r1/ec2:instances", []string{"ec2_instance"}, 0)
	res.MarkComplete("r1/ec2:volumes", []string{"ebs_volume"}, 0)
	res.MarkComplete("org/github:repos", []string{"github_repo"}, 0)
	store, findings := &delStore{}, &resolveRecorder{}

	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)

	assert.ElementsMatch(t, []string{"i-gone", "vol-gone"}, store.recorded)
	assert.ElementsMatch(t, []string{"i-gone", "vol-gone"}, store.deleted)
	assert.Positive(t, findings.resolved)

	res.Partial = false
	store, findings = &delStore{}, &resolveRecorder{}
	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)
	assert.ElementsMatch(t, []string{"i-gone", "vol-gone", "repo-absent"}, store.recorded, "a complete sweep retires every covered family")
}

// A partial sweep whose completed scopes are none of the partial-safe families
// retires nothing and offers no candidate for confirmation.
func TestReconcileDeletions_PartialResultWithoutSafeScopeRetiresNothing(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{"repo-absent": {AssetType: "github_repo"}}
	res := collect.Result{Partial: true}
	res.MarkComplete("org/github:repos", []string{"github_repo"}, 0)
	store, findings := &delStore{}, &resolveRecorder{}
	out := reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeGitHub, res, stored, time.Now(), false)
	assert.Empty(t, store.recorded)
	assert.Zero(t, findings.resolved)
	assert.True(t, out.known)
	for _, ids := range store.observed {
		assert.Empty(t, ids)
	}
}

// A scope that declared more assets than reached the result lost its payload:
// its absences are not deletions.
func TestReconcileDeletions_UndeliveredScopeRetiresNothing(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{"secret-a": {AssetType: "secretsmanager_secret", Region: "r1"}}
	res := collect.Result{}
	res.MarkComplete("r1/secretsmanager:secrets", []string{"secretsmanager_secret"}, 3)
	store, findings := &delStore{}, &resolveRecorder{}
	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)
	assert.Empty(t, store.recorded)

	// The ghost secret: deleted (or pending deletion) and no longer listed by a
	// region whose listing completed, so it retires with its findings.
	res = collect.Result{}
	res.MarkComplete("r1/secretsmanager:secrets", []string{"secretsmanager_secret"}, 0)
	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)
	assert.Equal(t, []string{"secret-a"}, store.recorded)
	assert.Positive(t, findings.resolved)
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

// fakeScopeReadStore is the connector service's scope-read store.
type fakeScopeReadStore struct {
	reads           map[string]map[string]time.Time
	writes          int
	readErr, setErr error
}

func (f *fakeScopeReadStore) ScopeReads(_ context.Context, id string) (map[string]time.Time, error) {
	return f.reads[id], f.readErr
}

func (f *fakeScopeReadStore) RecordScopeReads(_ context.Context, id string, scopes []string, at time.Time) error {
	f.writes++
	if f.setErr != nil {
		return f.setErr
	}
	if f.reads == nil {
		f.reads = map[string]map[string]time.Time{}
	}
	if f.reads[id] == nil {
		f.reads[id] = map[string]time.Time{}
	}
	for _, s := range scopes {
		f.reads[id][s] = at
	}
	return nil
}

// The scopes a sweep read in full reach the next sweep's cfg with their read
// time; scopes it did not read keep the time of their last full read.
func TestScopeReads_CarryToTheNextSweep(t *testing.T) {
	ctx := t.Context()
	store := &fakeScopeReadStore{}
	base := map[string]string{"region": "eu-west-1"}
	first := time.Unix(1000, 0)
	second := time.Unix(2000, 0)

	cfg, known := withScopeReads(ctx, store, "conn", base)
	assert.True(t, known)
	assert.NotContains(t, cfg, collect.ScopeReadsConfigKey, "nothing read yet, nothing handed on")
	recordScopeReads(ctx, store, "conn", nil, first)
	assert.Zero(t, store.writes, "a sweep that read no scope in full writes nothing")

	recordScopeReads(ctx, store, "conn", []string{"eu-west-1", "global services"}, first)
	recordScopeReads(ctx, store, "conn", []string{"global services"}, second)
	cfg, _ = withScopeReads(ctx, store, "conn", base)
	got := collect.DecodeScopeReads(cfg[collect.ScopeReadsConfigKey])
	assert.True(t, got["eu-west-1"].Equal(first), "a scope the later sweep did not read keeps its read")
	assert.True(t, got["global services"].Equal(second))
	assert.NotContains(t, base, collect.ScopeReadsConfigKey, "the connector's own config map is never written")
	assert.Equal(t, "eu-west-1", cfg["region"])
	other, _ := withScopeReads(ctx, store, "other", base)
	assert.NotContains(t, other, collect.ScopeReadsConfigKey,
		"one connector's reads never reorder another's sweep")
}

// A store that cannot be read costs the order and leaves the read ages
// unknown, and the sweep's reads are still recorded: a failed read must not
// cost the write.
func TestScopeReads_StoreFailuresFallBackToThePlainOrder(t *testing.T) {
	ctx := t.Context()
	base := map[string]string{"region": "eu-west-1"}
	store := &fakeScopeReadStore{readErr: errors.New("connection refused")}
	cfg, known := withScopeReads(ctx, store, "conn", base)
	assert.Equal(t, base, cfg)
	assert.False(t, known, "unread read times are unknown, not none")
	recordScopeReads(ctx, store, "conn", []string{"r1"}, time.Unix(1, 0))
	assert.Equal(t, 1, store.writes)

	failing := &fakeScopeReadStore{setErr: errors.New("connection refused")}
	recordScopeReads(ctx, failing, "conn", []string{"r1"}, time.Unix(1, 0))
	assert.Equal(t, 1, failing.writes, "a failed write is logged, not fatal")
}

// A region unreachable past the window is partial, and the note says since
// when, so an egress rule that always blocks a region is not in progress forever.
func TestUnreachableSince(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	created := now.Add(-30 * 24 * time.Hour)
	reads := scopeReadTimes{known: true, at: map[string]time.Time{"eu-west-1": now.Add(-2 * time.Hour), "me-south-1": time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)}}
	res := collect.Result{UnreachableScopes: []string{"eu-west-1", "me-south-1", "af-south-1"}}
	assert.Equal(t, "region me-south-1 unreachable since 2026-11-20T08:00:00Z (its last full read); "+
		"region af-south-1 unreachable and never read in full", unreachableSince(res, reads, created, now))
	assert.Empty(t, unreachableSince(collect.Result{UnreachableScopes: []string{"af-south-1"}}, reads, now.Add(-time.Hour), now),
		"a young connector has not had the window yet")
	assert.Empty(t, unreachableSince(collect.Result{}, reads, created, now))
}

// Read times that could not be loaded are unknown, never "never read": the
// note says so, and says why the sync is not counted as progress.
func TestUnreachableSince_UnknownReadTimes(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	res := collect.Result{Partial: true, BudgetOnly: true, ReadScopes: []string{"eu-west-1"},
		UnreadScopes: []string{"me-south-1", "us-east-2"}, UnreachableScopes: []string{"me-south-1"}}
	note := unreachableSince(res, scopeReadTimes{}, now.Add(-30*24*time.Hour), now)
	assert.Contains(t, note, "region me-south-1 unreachable; last full read unknown")
	assert.Contains(t, note, "not counted as progress")
	assert.NotContains(t, note, "never read in full")
	assert.Empty(t, syncPartialCause(res, true, scopeReadTimes{}, now.Add(-30*24*time.Hour), now), "the connector stays partial")
}
