//go:build integration

package reasoncache

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
func TestPGRepo_UpsertGet(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	svc := NewService(NewPGRepo(pool))

	id := "f-" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM reasoning_cache WHERE finding_id = $1", id)
	})

	// Miss before any write.
	_, err = svc.Get(ctx, id)
	require.ErrorIs(t, err, ErrNotFound)

	now := time.Now().UTC().Truncate(time.Second)
	e := Entry{
		FindingID: id, Fingerprint: "fp-1", ContextFingerprint: "ctx-1", EvidenceFingerprint: "ev-1", ActionClass: "remediate", Summary: "s", Rationale: "r",
		Outcome: "parked_for_approval", ConfidenceBand: "high", ConfidenceScore: 0.92,
		EffectiveN: 4.5, SampleCount: 6, BlastRadius: 3, CoVeConcerns: []string{"destructive on prod"},
		SafetyBand: "safe", DecidedAt: now,
	}
	require.NoError(t, svc.Put(ctx, e))

	got, err := svc.Get(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "fp-1", got.Fingerprint)
	require.Equal(t, "ctx-1", got.ContextFingerprint)
	require.Equal(t, "ev-1", got.EvidenceFingerprint)
	require.Equal(t, "remediate", got.ActionClass)
	require.WithinDuration(t, now, got.DecidedAt, time.Second)
	// The full 7-step trace round-trips, not just the plan.
	require.Equal(t, "high", got.ConfidenceBand)
	require.InDelta(t, 0.92, got.ConfidenceScore, 0.001)
	require.InDelta(t, 4.5, got.EffectiveN, 0.001)
	require.Equal(t, 6, got.SampleCount)
	require.Equal(t, 3, got.BlastRadius)
	require.Equal(t, []string{"destructive on prod"}, got.CoVeConcerns)
	// safety_band must survive the round-trip — the Decisions "Safe to Fix" list
	// reads it from here, and its absence is what made that list always empty.
	require.Equal(t, "safe", got.SafetyBand)
	require.Equal(t, LogicVersion, got.LogicVersion, "a fresh decision is recorded under the current logic version")
	require.False(t, got.Stale())

	// A decision carried forward keeps the version it was decided under.
	require.NoError(t, svc.Put(ctx, Entry{FindingID: id, Fingerprint: "fp-old", ActionClass: "observe", DecidedAt: now, LogicVersion: "v1"}))
	got, err = svc.Get(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "v1", got.LogicVersion)
	require.True(t, got.Stale())
	stale, err := svc.ListStale(ctx, 10000)
	require.NoError(t, err)
	require.Contains(t, stale, StalePlan{FindingID: id}, "the stale-reason sweep finds it, not pending (observe, no outcome)")

	// Upsert overwrites by finding_id.
	require.NoError(t, svc.Put(ctx, Entry{FindingID: id, Fingerprint: "fp-2", ActionClass: "observe", DecidedAt: now}))
	got, err = svc.Get(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "fp-2", got.Fingerprint)
	require.Equal(t, "observe", got.ActionClass)
}

// The pending scan ranks by action class before its limit, counts what is
// pending per class, and finds named findings whatever the window holds.
func TestPGRepo_PendingRanksCountsAndFinds(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	svc := NewService(NewPGRepo(pool))

	prefix := "pend-" + time.Now().Format("150405.000000") + "-"
	before, err := svc.CountPending(ctx)
	require.NoError(t, err)
	now := time.Now().UTC()
	rows := []Entry{
		{FindingID: prefix + "observe-new", ActionClass: "observe", Outcome: "escalated", DecidedAt: now},
		{FindingID: prefix + "isolate-old", ActionClass: "isolate", Outcome: "escalated", DecidedAt: now.Add(-time.Hour)},
		{FindingID: prefix + "remediate", ActionClass: "remediate", Outcome: "parked_for_approval", DecidedAt: now.Add(-time.Minute)},
		{FindingID: prefix + "done", ActionClass: "isolate", Outcome: "observed", DecidedAt: now},
	}
	ids := make([]string, len(rows))
	for i, e := range rows {
		e.Fingerprint = "fp"
		require.NoError(t, svc.Put(ctx, e))
		ids[i] = e.FindingID
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM reasoning_cache WHERE finding_id = ANY($1)", ids)
	})

	after, err := svc.CountPending(ctx)
	require.NoError(t, err)
	require.Equal(t, before["isolate"]+1, after["isolate"], "an observed decision is not pending")
	require.Equal(t, before["observe"]+1, after["observe"])

	total := 100
	for _, n := range after {
		total += n
	}
	all, err := svc.ListPending(ctx, PendingQuery{Limit: total})
	require.NoError(t, err)
	pos := map[string]int{}
	for i, e := range all {
		pos[e.FindingID] = i
	}
	require.Less(t, pos[prefix+"isolate-old"], pos[prefix+"remediate"], "isolate ranks ahead of remediate, however old")
	require.Less(t, pos[prefix+"remediate"], pos[prefix+"observe-new"], "observe ranks last, however new")

	// A window read after a key resumes right past it, in the same order.
	cut := pos[prefix+"remediate"]
	rest, err := svc.ListPending(ctx, PendingQuery{Limit: total, After: all[cut].ScanKey()})
	require.NoError(t, err)
	require.Equal(t, all[cut+1:], rest)

	found, err := svc.PendingFor(ctx, []string{prefix + "isolate-old", prefix + "done", prefix + "missing"})
	require.NoError(t, err)
	require.Len(t, found, 1)
	require.Equal(t, prefix+"isolate-old", found[0].FindingID)
}

// Within an action class the scan reads an unknown priority first, then the
// most urgent, then the oldest; stamping a priority fills only an unknown one.
func TestPGRepo_PendingRanksByPriorityThenAge(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	svc := NewService(NewPGRepo(pool))

	prefix := "prio-" + time.Now().Format("150405.000000") + "-"
	now := time.Now().UTC()
	rows := []Entry{
		{FindingID: prefix + "routine-old", QueuePriority: 1040, QueuePriorityKnown: true, DecidedAt: now.Add(-48 * time.Hour)},
		{FindingID: prefix + "mustfix-old", QueuePriority: 13061, QueuePriorityKnown: true, DecidedAt: now.Add(-24 * time.Hour)},
		{FindingID: prefix + "mustfix-new", QueuePriority: 13061, QueuePriorityKnown: true, DecidedAt: now},
		{FindingID: prefix + "unknown", DecidedAt: now},
	}
	ids := make([]string, len(rows))
	for i, e := range rows {
		e.Fingerprint, e.ActionClass, e.Outcome = "fp", "x-"+prefix, "escalated"
		require.NoError(t, svc.Put(ctx, e))
		ids[i] = e.FindingID
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM reasoning_cache WHERE finding_id = ANY($1)", ids)
	})

	got, err := svc.ListPending(ctx, PendingQuery{Limit: 10, ActionClass: "x-" + prefix})
	require.NoError(t, err)
	var order []string
	for _, e := range got {
		order = append(order, e.FindingID)
	}
	require.Equal(t, []string{prefix + "unknown", prefix + "mustfix-old", prefix + "mustfix-new", prefix + "routine-old"}, order)

	require.NoError(t, svc.SetQueuePriorities(ctx, map[string]int{prefix + "unknown": 5, prefix + "mustfix-old": 1}))
	stamped, err := svc.Get(ctx, prefix+"unknown")
	require.NoError(t, err)
	require.True(t, stamped.QueuePriorityKnown)
	require.Equal(t, 5, stamped.QueuePriority)
	kept, err := svc.Get(ctx, prefix+"mustfix-old")
	require.NoError(t, err)
	require.Equal(t, 13061, kept.QueuePriority, "a known priority is left as Decide wrote it")
}
