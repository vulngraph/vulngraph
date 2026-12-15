//go:build integration

package note

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
func TestPGRepo_Proposals(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	repo := NewPGRepo(pool)
	suffix := time.Now().Format("150405.000000")
	assetID, author := "it-prop-asset-"+suffix, "it-prop-"+suffix
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM notes WHERE author = $1", author)
		require.NoError(t, err)
	})
	now := time.Now()
	propose := func(credential, repoName string, caps Caps) (Note, error) {
		value := json.RawMessage(fmt.Sprintf(`{"repo":%q}`, repoName))
		n := Note{
			SubjectKind: SubjectAsset, SubjectID: assetID, Author: author, AuthorKind: AuthorAgent, Status: StatusProposed,
			ExpiresAt: now.Add(AgentMaxExpiry), Relation: RelationDeploysFrom, Value: value, Audience: []string{},
			VerifyBy: now.Add(AgentMaxExpiry), ContentHash: ContentHash(SubjectAsset, assetID, RelationDeploysFrom, value, nil),
			Evidence: []Evidence{{EvidenceFinding, "f-1"}, {EvidenceRun, "run-1"}},
			Proposer: Proposer{CredentialID: credential, CredentialName: "name-" + credential, UserID: "u-" + credential},
		}
		return repo.InsertIfRoom(ctx, n, now, caps)
	}

	mine, err := propose("k-a", "acme/one", DefaultCaps())
	require.NoError(t, err)
	require.Equal(t, StatusProposed, mine.Status)
	require.Equal(t, []Evidence{{EvidenceFinding, "f-1"}, {EvidenceRun, "run-1"}}, mine.Evidence)
	require.Equal(t, Proposer{CredentialID: "k-a", CredentialName: "name-k-a", UserID: "u-k-a"}, mine.Proposer, "the repo stores the principal it is given; the service forms it")
	require.Empty(t, mine.Citations)

	t.Run("only the proposing credential reads it back", func(t *testing.T) {
		subjects := []Subject{{SubjectAsset, assetID}}
		for viewer, want := range map[string]int{"k-a": 1, "k-b": 0, "": 0} {
			got, err := repo.ListClaims(ctx, subjects, now, viewer)
			require.NoError(t, err)
			require.Len(t, got, want, "viewer %q", viewer)
		}
		for viewer, want := range map[string]int{"k-a": 1, "k-b": 0, "": 0} {
			got, err := repo.SearchClaims(ctx, ClaimFilter{SubjectID: assetID, Viewer: viewer}, now, 10)
			require.NoError(t, err)
			require.Len(t, got, want, "search viewer %q", viewer)
		}
		scoped := ClaimFilter{SubjectID: assetID, Scoped: true, AudienceAny: []string{"*", "111"}, ScopeAccounts: []string{"111"}, Viewer: "k-a"}
		got, err := repo.SearchClaims(ctx, scoped, now, 10)
		require.NoError(t, err)
		require.Len(t, got, 1, "a scoped author reads its own proposal though its audience is empty")
		scoped.Viewer = "k-b"
		got, err = repo.SearchClaims(ctx, scoped, now, 10)
		require.NoError(t, err)
		require.Empty(t, got)
	})
	t.Run("the declared-claim listings leave proposals out", func(t *testing.T) {
		page, err := repo.ListClaimsPage(ctx, SubjectAsset, assetID, now, nil, 10)
		require.NoError(t, err)
		require.Empty(t, page)
		byRelation, err := repo.ListByRelation(ctx, RelationDeploysFrom, SubjectAsset, assetID, now, 10)
		require.NoError(t, err)
		require.Empty(t, byRelation)
		review, err := repo.ListProposed(ctx, now, 1000, false)
		require.NoError(t, err)
		var found bool
		for _, n := range review {
			found = found || n.ID == mine.ID
		}
		require.True(t, found)
	})
	t.Run("proposals are counted apart from claims and notes", func(t *testing.T) {
		caps := DefaultCaps()
		caps.Claims, caps.PerSubjectClaims, caps.AgentNotes, caps.PerSubject = 0, 0, 0, 0
		_, err := propose("k-a", "acme/two", caps)
		require.NoError(t, err, "no room for claims or notes is room for proposals")

		caps = DefaultCaps()
		caps.PerSubjectProposals = 2
		_, err = propose("k-a", "acme/three", caps)
		require.ErrorIs(t, err, ErrTooManyProposals, "per principal and subject")
		_, err = propose("k-b", "acme/three-b", caps)
		require.NoError(t, err, "another principal's proposals do not count against this one")
		caps = DefaultCaps()
		caps.CredentialProposals = 2
		_, err = propose("k-a", "acme/four", caps)
		require.ErrorIs(t, err, ErrTooManyProposals, "per credential")
		caps = DefaultCaps()
		caps.Proposals = 0
		_, err = propose("k-c", "acme/five", caps)
		require.ErrorIs(t, err, ErrTooManyProposals, "in all")
	})
	t.Run("a citation is recorded once and never by the proposer", func(t *testing.T) {
		require.NoError(t, repo.AddCitation(ctx, mine.ID, "k-a"))
		require.NoError(t, repo.AddCitation(ctx, mine.ID, "k-b"))
		require.NoError(t, repo.AddCitation(ctx, mine.ID, "k-b"))
		got, err := repo.Get(ctx, mine.ID)
		require.NoError(t, err)
		require.Equal(t, []string{"k-b"}, got.Citations)
		require.Equal(t, StatusProposed, got.Status, "a citation never attests")
	})
	t.Run("the outcome is stamped on a confirmed claim only, once per fix", func(t *testing.T) {
		fixed, verifyBy := now.Add(-time.Hour).UTC().Truncate(time.Millisecond), now.Add(10*24*time.Hour).UTC().Truncate(time.Millisecond)
		require.NoError(t, repo.SetOutcomeVerified(ctx, mine.ID, fixed, verifyBy, now))
		got, err := repo.Get(ctx, mine.ID)
		require.NoError(t, err)
		require.True(t, got.VerifiedByOutcomeAt.IsZero(), "a proposal is never verified by outcome")

		_, err = repo.Confirm(ctx, mine, "boss@b.example", "not-the-hash", now, DefaultCaps(), nil, "")
		require.ErrorIs(t, err, ErrNotFound, "accepting matches on the content hash in the update itself")
		noRoom := DefaultCaps()
		noRoom.PerSubjectClaims = 0
		_, err = repo.Confirm(ctx, mine, "boss@b.example", mine.ContentHash, now, noRoom, nil, "")
		require.ErrorIs(t, err, ErrTooManyClaims, "accepting a claim counts against the claim caps")
		confirmed, err := repo.Confirm(ctx, mine, "boss@b.example", mine.ContentHash, now, DefaultCaps(), nil, "")
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, confirmed.Status)
		require.NoError(t, repo.SetOutcomeVerified(ctx, mine.ID, fixed, verifyBy, now))
		got, err = repo.Get(ctx, mine.ID)
		require.NoError(t, err)
		require.True(t, fixed.Equal(got.VerifiedByOutcomeAt))
		require.True(t, verifyBy.Equal(got.VerifyBy))

		require.NoError(t, repo.SetOutcomeVerified(ctx, mine.ID, fixed, verifyBy.Add(time.Hour), now))
		got, err = repo.Get(ctx, mine.ID)
		require.NoError(t, err)
		require.True(t, verifyBy.Equal(got.VerifyBy), "the same fix is not taken twice")
	})
}

func TestPGRepo_KnowledgeGaps(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	repo := NewPGRepo(pool)
	suffix := time.Now().Format("150405.000000")
	once, many, bounded := "it-gap-once-"+suffix, "it-gap-many-"+suffix, "it-gap-bounded-"+suffix
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM knowledge_gaps WHERE subject_id = ANY($1)", []string{once, many, bounded})
		require.NoError(t, err)
	})
	now := time.Now()
	record := func(at time.Time, subject, credential string) {
		require.NoError(t, repo.RecordGap(ctx, at, Gap{SubjectKind: SubjectAsset, SubjectID: subject, Account: "111", Credential: credential}))
	}
	for range 5 {
		record(now, once, "k-a")
	}
	record(now, many, "k-a")
	record(now, many, "k-b")
	record(now.Add(-24*time.Hour), many, "k-c")
	record(now.Add(-30*24*time.Hour), many, "k-old")
	for i := range 20 {
		record(now, bounded, fmt.Sprint("k-", i))
	}

	rows, err := repo.TopGaps(ctx, now.Add(-GapWindow), MinGapCredentials, 1000)
	require.NoError(t, err)
	got := map[string]GapRow{}
	for _, r := range rows {
		got[r.SubjectID] = r
	}
	require.NotContains(t, got, once, "one credential asking five times is not a gap")
	require.Equal(t, GapRow{SubjectKind: SubjectAsset, SubjectID: many, Account: "111", Lookups: 3, Credentials: 3}, got[many], "the old day is outside the window")
	require.Equal(t, MaxGapCredentials, got[bounded].Credentials, "the credentials kept for a day are bounded")
	require.Equal(t, 20, got[bounded].Lookups, "the lookups are not")

	n, err := repo.DeleteGapsBefore(ctx, now.Add(-14*24*time.Hour))
	require.NoError(t, err)
	require.GreaterOrEqual(t, n, int64(1))
}
