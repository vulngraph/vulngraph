//go:build integration

package note

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate), including 00034.
func TestPGRepo_SyncedClaims(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	repo := NewPGRepo(pool)
	suffix := time.Now().Format("150405.000000")
	origin := "it-sync/net-" + suffix
	account := "it-acct-" + suffix
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM notes WHERE origin_ref = $1", origin)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "DELETE FROM note_sync_tombstones WHERE origin_ref = $1", origin)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "DELETE FROM note_sync_ignored WHERE origin_ref = $1", origin)
		require.NoError(t, err)
	})
	now := time.Now()
	synced := func(kind, id, relation string, value any, status string) Note {
		raw, err := json.Marshal(value)
		require.NoError(t, err)
		n := Note{
			SubjectKind: kind, SubjectID: id, Relation: relation, Value: raw, Author: "sync:github:" + origin, AuthorKind: AuthorSync,
			Status: status, ExpiresAt: now.Add(SyncClaimTTL), Origin: OriginSyncGitHub, OriginRef: origin, OriginRefID: "node-it", OriginName: "It-Sync/Net", Anchor: "blob1",
			Audience: []string{"*"},
		}
		n.ContentHash = ContentHash(kind, id, relation, raw, n.Audience)
		saved, err := repo.InsertSynced(ctx, n)
		require.NoError(t, err)
		return saved
	}
	fact := synced(SubjectRepo, origin, RelationRunbook, urlValue{URL: "https://wiki.example.com/net"}, StatusConfirmed)
	lead := synced(SubjectAccount, account, RelationDeploysFrom, repoValue{Repo: origin}, StatusProposed)
	require.Equal(t, AuthorSync, fact.AuthorKind)
	require.Equal(t, origin, fact.OriginRef)
	require.Equal(t, "blob1", lead.Anchor)

	t.Run("they read back for any viewer, a lead included, and for the review queue", func(t *testing.T) {
		got, err := repo.ListClaims(ctx, []Subject{{SubjectRepo, origin}, {SubjectAccount, account}}, now, "")
		require.NoError(t, err)
		require.Len(t, got, 2)
		review, err := repo.ListProposed(ctx, now, 1000, true)
		require.NoError(t, err)
		var found bool
		for _, n := range review {
			found = found || n.ID == lead.ID
		}
		require.True(t, found, "an account lead is in the review queue")
	})
	t.Run("a scoped search finds a repo claim by audience", func(t *testing.T) {
		f := ClaimFilter{SubjectID: origin, Scoped: true, AudienceAny: []string{"*", "111"}, ScopeAccounts: []string{"111"}}
		got, err := repo.SearchClaims(ctx, f, now, 10)
		require.NoError(t, err)
		require.Len(t, got, 1)
		f.AudienceAny = []string{"222"}
		got, err = repo.SearchClaims(ctx, f, now, 10)
		require.NoError(t, err)
		require.Empty(t, got)
	})
	t.Run("they take no part in the caps", func(t *testing.T) {
		caps := Caps{PerSubject: 1, PerSubjectClaims: 1, Claims: 1, PerSubjectProposals: 1, CredentialProposals: 1, Proposals: 1}
		personal := Note{
			SubjectKind: SubjectAccount, SubjectID: account, Author: "it", AuthorKind: AuthorPerson, Status: StatusConfirmed,
			ExpiresAt: now.Add(day), Relation: RelationRunbook, Value: json.RawMessage(`{"url":"https://x.example.com"}`),
		}
		saved, err := repo.InsertIfRoom(ctx, personal, now, caps)
		require.NoError(t, err, fmt.Sprintf("the synced claims on %s must not fill the per-subject cap", account))
		require.NoError(t, repo.Delete(ctx, saved.ID))
	})
	t.Run("renew re-anchors and clears the unread mark; an attested claim keeps its audience", func(t *testing.T) {
		marked, err := repo.MarkSyncedUnread(ctx, origin, now)
		require.NoError(t, err)
		require.EqualValues(t, 2, marked)
		again, err := repo.MarkSyncedUnread(ctx, origin, now.Add(time.Hour))
		require.NoError(t, err)
		require.Zero(t, again, "already unread")

		require.NoError(t, repo.RenewSynced(ctx, fact.ID, "blob2", now.Add(2*SyncClaimTTL), true, []string{"111"}, "h1"))
		accepted, err := repo.Confirm(ctx, lead, "boss", lead.ContentHash, now, DefaultCaps(), []string{"222"}, "h2")
		require.NoError(t, err)
		require.Equal(t, []string{"222"}, accepted.Audience)
		require.NoError(t, repo.RenewSynced(ctx, lead.ID, "blob2", now.Add(2*SyncClaimTTL), false, []string{"*"}, "h3"))

		rows, err := repo.ListSynced(ctx, origin)
		require.NoError(t, err)
		require.Len(t, rows, 2)
		for _, r := range rows {
			require.Equal(t, "blob2", r.Anchor)
			require.True(t, r.SourceUnreadAt.IsZero(), "a re-read clears the mark")
		}
		byID := map[string]Note{rows[0].ID: rows[0], rows[1].ID: rows[1]}
		require.Equal(t, []string{"111"}, byID[fact.ID].Audience)
		require.Equal(t, "h1", byID[fact.ID].ContentHash)
		require.Equal(t, []string{"222"}, byID[lead.ID].Audience)
		require.Equal(t, "h2", byID[lead.ID].ContentHash)
	})
	t.Run("the repos with claims, and deleting them", func(t *testing.T) {
		repos, err := repo.ListSyncedRepos(ctx)
		require.NoError(t, err)
		require.Contains(t, repos, SyncedRepo{Ref: origin, Name: "It-Sync/Net", ID: "node-it"})
		n, err := repo.DeleteSynced(ctx, []string{fact.ID, lead.ID})
		require.NoError(t, err)
		require.EqualValues(t, 2, n)
	})
	t.Run("a scoped search finds a file lead by its audience, not by being proposed", func(t *testing.T) {
		lead := synced(SubjectAccount, account+"-b", RelationDeploysFrom, repoValue{Repo: origin}, StatusProposed)
		t.Cleanup(func() { _, _ = repo.DeleteSynced(ctx, []string{lead.ID}) })
		f := ClaimFilter{SubjectID: lead.SubjectID, Scoped: true, AudienceAny: []string{"*"}, ScopeAccounts: []string{lead.SubjectID}}
		got, err := repo.SearchClaims(ctx, f, now, 10)
		require.NoError(t, err)
		require.Len(t, got, 1)
		f.AudienceAny = []string{"222"}
		got, err = repo.SearchClaims(ctx, f, now, 10)
		require.NoError(t, err)
		require.Empty(t, got, "a proposal from a file passes the audience check like any claim")
	})
	t.Run("the review queue lists file leads apart from other proposals", func(t *testing.T) {
		lead := synced(SubjectAccount, account+"-c", RelationDeploysFrom, repoValue{Repo: origin}, StatusProposed)
		t.Cleanup(func() { _, _ = repo.DeleteSynced(ctx, []string{lead.ID}) })
		files, err := repo.ListProposed(ctx, now, 1000, true)
		require.NoError(t, err)
		agents, err := repo.ListProposed(ctx, now, 1000, false)
		require.NoError(t, err)
		require.True(t, slices.ContainsFunc(files, func(n Note) bool { return n.ID == lead.ID }))
		require.False(t, slices.ContainsFunc(agents, func(n Note) bool { return n.ID == lead.ID }))
	})
	t.Run("tombstones and ignored repos are stored", func(t *testing.T) {
		tomb := Tombstone{OriginRef: origin, OriginRefID: "node-it", SyncKey: "k1", Anchor: "blob1"}
		require.NoError(t, repo.AddTombstone(ctx, tomb))
		tomb.Anchor = "blob2"
		require.NoError(t, repo.AddTombstone(ctx, tomb))
		require.NoError(t, repo.AddTombstone(ctx, Tombstone{OriginRef: origin, OriginRefID: "node-it", SyncKey: "k2", Anchor: "blob2"}))
		got, err := repo.ListTombstones(ctx, origin)
		require.NoError(t, err)
		require.ElementsMatch(t, []Tombstone{tomb, {OriginRef: origin, OriginRefID: "node-it", SyncKey: "k2", Anchor: "blob2"}}, got)
		require.NoError(t, repo.DeleteTombstones(ctx, origin, []string{"k1"}))
		got, err = repo.ListTombstones(ctx, origin)
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.NoError(t, repo.DeleteTombstones(ctx, origin, nil))
		got, err = repo.ListTombstones(ctx, origin)
		require.NoError(t, err)
		require.Empty(t, got)

		require.NoError(t, repo.SetIgnored(ctx, origin, "boss", true))
		ignored, err := repo.ListIgnored(ctx)
		require.NoError(t, err)
		require.Contains(t, ignored, origin)
		require.NoError(t, repo.SetIgnored(ctx, origin, "boss", false))
		ignored, err = repo.ListIgnored(ctx)
		require.NoError(t, err)
		require.NotContains(t, ignored, origin)
	})
	t.Run("the table refuses a sync row without an origin, and a person's row with one", func(t *testing.T) {
		_, err := pool.Exec(ctx, `INSERT INTO notes (subject_kind, subject_id, author, author_kind, status, expires_at, relation, origin, origin_ref)
			VALUES ('repo', 'it/x', 'a', 'sync', 'confirmed', now() + interval '1 day', 'runbook', '', '')`)
		require.Error(t, err)
		_, err = pool.Exec(ctx, `INSERT INTO notes (subject_kind, subject_id, author, author_kind, status, expires_at, relation, origin, origin_ref)
			VALUES ('repo', 'it/x', 'a', 'person', 'confirmed', now() + interval '1 day', 'runbook', 'sync:github', 'it/x')`)
		require.Error(t, err)
	})
}
