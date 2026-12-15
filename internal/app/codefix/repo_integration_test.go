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
	t.Cleanup(func() {
		for _, table := range []string{"code_fix_links", "code_fix_tags", "code_fix_precedents"} {
			_, _ = pool.Exec(ctx, "DELETE FROM "+table+" WHERE finding_id = $1", finding)
		}
	})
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

// A closed link is still polled so a reopen is seen; one past the tracking
// window with no result says so, and a link's checks fields survive the round trip.
func TestCodeFixLinks_ClosedIsTrackedAndExpiredLinksSayWhy(t *testing.T) {
	r, finding, ctx := itRepo(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	in := itLink(finding, 1)
	in.BaseRef, in.PRAuthor, in.PRCreatedAt, in.OutsideIncomplete = "main", "fix-bot", now.Add(-time.Hour), true
	l, err := r.InsertLink(ctx, in, now)
	require.NoError(t, err)
	require.Equal(t, "main", l.BaseRef)
	require.Equal(t, "fix-bot", l.PRAuthor)
	require.True(t, l.PRCreatedAt.Equal(in.PRCreatedAt))
	require.True(t, l.OutsideIncomplete)

	require.NoError(t, r.RecordPoll(ctx, l.ID, PRClosed, "", time.Time{}, now))
	todo, err := r.LinksToTrack(ctx, now.Add(-time.Hour), 10)
	require.NoError(t, err)
	require.Contains(t, ids(todo), l.ID, "a closed pull request may be reopened")
	require.NoError(t, r.RecordPoll(ctx, l.ID, PROpen, "", time.Time{}, now))

	require.NoError(t, r.StopTracking(ctx, now.Add(-time.Hour), now), "inside the window nothing stops")
	got, err := r.LinksForFinding(ctx, finding)
	require.NoError(t, err)
	require.Empty(t, got[0].PollError)
	require.NoError(t, r.StopTracking(ctx, now.Add(time.Hour), now))
	got, err = r.LinksForFinding(ctx, finding)
	require.NoError(t, err)
	require.Equal(t, PollErrTrackingStopped, got[0].PollError)
}

func ids(ls []Link) []string {
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = l.ID
	}
	return out
}

func TestCodeFixTags_IssueFindScanAndConsume(t *testing.T) {
	r, finding, ctx := itRepo(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	tag := Tag{
		Token: "it" + uuid.NewString(), Branch: "vulngraph/fix-x-abc", FindingID: finding, Repo: "acme-corp/infra", Path: "main.tf",
		Agent: "key:it", IssuedBy: "u1", IssuerAuthority: 4, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	saved, err := r.InsertTag(ctx, tag)
	require.NoError(t, err)
	require.NotEmpty(t, saved.ID)

	got, ok, err := r.ActiveTag(ctx, finding, tag.Repo, tag.Path, tag.Agent, "", now)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, saved.ID, got.ID)
	n, err := r.CountActiveTags(ctx, finding, now)
	require.NoError(t, err)
	require.Equal(t, 1, n)

	out, err := r.OutstandingTags(ctx, now, now.Add(-time.Hour), 1000)
	require.NoError(t, err)
	require.Contains(t, tagIDs(out), saved.ID)
	require.NoError(t, r.RefuseTag(ctx, saved.ID, now))
	out, err = r.OutstandingTags(ctx, now, now.Add(-time.Hour), 1000)
	require.NoError(t, err)
	require.NotContains(t, tagIDs(out), saved.ID, "a refusal within the retry window hides it")
	require.NoError(t, r.RefuseTag(ctx, saved.ID, now.Add(-2*time.Hour)))
	out, err = r.OutstandingTags(ctx, now, now.Add(-time.Hour), 1000)
	require.NoError(t, err)
	require.Contains(t, tagIDs(out), saved.ID, "a refusal older than the retry window does not hide it")

	require.NoError(t, r.ScanTags(ctx, []string{saved.ID}, now))
	require.NoError(t, r.ConsumeTag(ctx, saved.ID, now))
	_, ok, err = r.ActiveTag(ctx, finding, tag.Repo, tag.Path, tag.Agent, "", now)
	require.NoError(t, err)
	require.False(t, ok, "a used tag is no longer active")
}

func tagIDs(ts []Tag) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.ID
	}
	return out
}

func TestCodeFixPrecedents_AStrongerChannelReplacesAWeakerOne(t *testing.T) {
	r, finding, ctx := itRepo(t)
	check := "it-check-" + uuid.NewString()
	now := time.Now().UTC().Truncate(time.Microsecond)
	rec := func(channel string) {
		require.NoError(t, r.RecordPrecedent(ctx, Precedent{
			FindingID: finding, CheckID: check, Channel: channel, AssetID: "a", AccountID: "111", Repo: "acme-corp/infra", Path: "main.tf",
			PRURL: "https://github.com/acme-corp/infra/pull/1", Files: []string{"main.tf"}, FixedAt: now,
		}, now))
	}
	rec(ChannelExecutor)
	rec(ChannelOutOfBand)
	got, err := r.PrecedentChannelsOf(ctx, []string{finding})
	require.NoError(t, err)
	require.Equal(t, ChannelExecutor, got[finding], "a weaker channel changes nothing")
	rec(ChannelPR)
	got, err = r.PrecedentChannelsOf(ctx, []string{finding})
	require.NoError(t, err)
	require.Equal(t, ChannelPR, got[finding])

	ps, err := r.Precedents(ctx, check, now.Add(-time.Hour), 10, PrecedentScope{})
	require.NoError(t, err)
	require.Len(t, ps, 1)
	require.Equal(t, []string{"main.tf"}, ps[0].Files)
	cs, err := r.PrecedentChannels(ctx, check, now.Add(-time.Hour), PrecedentScope{})
	require.NoError(t, err)
	require.Equal(t, []ChannelCount{{ChannelPR, 1}}, cs)
	// A credential limited to account 999 sees nothing: the row is in 111 and names a repo.
	mine := PrecedentScope{Limited: true, Accounts: []string{"999"}}
	ps, err = r.Precedents(ctx, check, now.Add(-time.Hour), 10, mine)
	require.NoError(t, err)
	require.Empty(t, ps)
	cs, err = r.PrecedentChannels(ctx, check, now.Add(-time.Hour), mine)
	require.NoError(t, err)
	require.Empty(t, cs)
	old, err := r.Precedents(ctx, check, now.Add(time.Hour), 10, PrecedentScope{})
	require.NoError(t, err)
	require.Empty(t, old)
}

func TestCodeFixCredential_UnknownCredentialIsNotFound(t *testing.T) {
	r, _, ctx := itRepo(t)
	for _, p := range []string{"key:" + uuid.NewString(), "identity:" + uuid.NewString(), "oauth:" + uuid.NewString()} {
		_, err := r.Credential(ctx, p)
		require.ErrorIs(t, err, ErrNotFound, p)
	}
}
