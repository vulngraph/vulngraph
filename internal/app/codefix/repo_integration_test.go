//go:build integration

package codefix

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

const pgDSN = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"

// Requires `docker compose up` and applied migrations (graph migrate).
func itRepo(t *testing.T) (*PGRepo, string, context.Context) {
	t.Helper()
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	finding := "it-" + uuid.NewString()
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM code_fix_links WHERE finding_id = $1", finding) })
	return NewPGRepo(pool), finding, ctx
}

func itLink(finding string, n int) Link {
	return Link{
		FindingID: finding, AssetID: "asset-1", Repo: "acme-corp/infra", Path: "main.tf", Number: n,
		URL: "https://github.com/acme-corp/infra/pull/1", Gate: GatePRReview, Agent: "key:it", LinkedBy: "it@example.com", State: PROpen,
	}
}

// Linking is idempotent, a poll records a merge once, and an outcome is
// recorded once and never moved off fixed.
func TestCodeFixLinks_Lifecycle(t *testing.T) {
	r, finding, ctx := itRepo(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	l, err := r.InsertLink(ctx, itLink(finding, 1), now)
	require.NoError(t, err)
	again, err := r.InsertLink(ctx, itLink(finding, 1), now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, l.ID, again.ID)
	n, err := r.CountLinks(ctx, finding)
	require.NoError(t, err)
	require.Equal(t, 1, n)

	todo, err := r.LinksToTrack(ctx, now.Add(-time.Hour), 10)
	require.NoError(t, err)
	require.Contains(t, ids(todo), l.ID)

	merged := now.Add(time.Minute)
	require.NoError(t, r.RecordPoll(ctx, l.ID, PRMerged, "abc", merged, now))
	require.NoError(t, r.RecordPoll(ctx, l.ID, PROpen, "other", merged.Add(time.Hour), now), "a merged link stays merged")
	got, err := r.LinksForFinding(ctx, finding)
	require.NoError(t, err)
	require.Equal(t, PRMerged, got[0].State)
	require.Equal(t, "abc", got[0].MergeCommit)
	require.True(t, got[0].MergedAt.Equal(merged))

	changed, err := r.RecordOutcome(ctx, l.ID, OutcomeUnchanged, now)
	require.NoError(t, err)
	require.True(t, changed)
	changed, err = r.RecordOutcome(ctx, l.ID, OutcomeUnchanged, now)
	require.NoError(t, err)
	require.False(t, changed, "the same outcome again changes nothing")
	changed, err = r.RecordOutcome(ctx, l.ID, OutcomeFixed, now)
	require.NoError(t, err)
	require.True(t, changed)
	changed, err = r.RecordOutcome(ctx, l.ID, OutcomeUnchanged, now)
	require.NoError(t, err)
	require.False(t, changed, "a fixed link stays fixed")

	todo, err = r.LinksToTrack(ctx, now.Add(-time.Hour), 10)
	require.NoError(t, err)
	require.NotContains(t, ids(todo), l.ID, "a fixed link leaves the work list")
}

func TestCodeFixLinks_TrackingIsBoundedByAgeAndLimit(t *testing.T) {
	r, finding, ctx := itRepo(t)
	now := time.Now().UTC()
	for n := 1; n <= 3; n++ {
		_, err := r.InsertLink(ctx, itLink(finding, n), now)
		require.NoError(t, err)
	}
	got, err := r.LinksToTrack(ctx, now.Add(-time.Hour), 2)
	require.NoError(t, err)
	require.LessOrEqual(t, len(got), 2)
	got, err = r.LinksToTrack(ctx, now.Add(time.Hour), 100)
	require.NoError(t, err)
	for _, l := range got {
		require.NotEqual(t, finding, l.FindingID, "a link older than the cutoff is not tracked")
	}
}

func ids(ls []Link) []string {
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = l.ID
	}
	return out
}
