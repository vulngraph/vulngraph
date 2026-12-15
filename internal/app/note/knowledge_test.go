package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// seedClaim stores a claim straight into the fake repo with the given audience.
func seedClaim(t *testing.T, repo *fakeRepo, id, relation, kind, subject, value string, audience ...string) Note {
	t.Helper()
	n := Note{
		ID: id, SubjectKind: kind, SubjectID: subject, Author: "alice@example.com", AuthorKind: AuthorPerson,
		Status: StatusConfirmed, CreatedAt: testNow.Add(-day), ExpiresAt: testNow.Add(100 * day), VerifyBy: testNow.Add(30 * day),
		Relation: relation, Value: json.RawMessage(value), Audience: audience,
	}
	repo.rows[id] = n
	return n
}

func freshCheck(repo *fakeRepo, id string, age time.Duration) {
	repo.checks[id] = AnchorCheck{NoteID: id, State: CheckFresh, CheckedAt: testNow.Add(-age)}
}

func scopedCtx(t *testing.T, accounts ...string) context.Context {
	return estatescope.With(context.Background(), scopeOf(t, accounts...))
}

func TestKnowledgeFor(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	seedClaim(t, repo, "c-asset", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`, "111")
	seedClaim(t, repo, "c-acct", RelationRunbook, SubjectAccount, "111", `{"url":"https://wiki.example.com/rb"}`, "111")
	seedClaim(t, repo, "c-estate", RelationGroundRule, SubjectEstate, EstateSubjectID, `{"text":"two reviewers"}`, "*")
	seedClaim(t, repo, "c-other", RelationRunbook, SubjectAsset, "a-2", `{"url":"https://x.example.com"}`, "*")
	freshCheck(repo, "c-asset", time.Hour)

	got, err := svc.KnowledgeFor(context.Background(), "a-1", "111", nil)
	require.NoError(t, err)
	require.True(t, got.Known)
	var ids []string
	for _, c := range got.Claims {
		ids = append(ids, c.ClaimID)
		require.Equal(t, UseAnswer, c.Use)
	}
	require.Equal(t, []string{"c-asset", "c-acct", "c-estate"}, ids, "asset, then account, then estate")
	require.Equal(t, CheckFresh, got.Claims[0].Check.State)
	require.Nil(t, got.Claims[1].Check)
	require.False(t, got.WithheldKnown)

	t.Run("an account's declared team is verify_first until its fingerprint exists", func(t *testing.T) {
		r := newFakeRepo()
		s, _ := clockedService(r)
		seedClaim(t, r, "c-team", RelationAccountableTeam, SubjectAccount, "111", `{"team":"payments"}`, "111")
		got, err := s.KnowledgeFor(context.Background(), "a-1", "111", nil)
		require.NoError(t, err)
		require.Equal(t, UseVerifyFirst, got.Claims[0].Use)
	})

	t.Run("nothing to say builds no block", func(t *testing.T) {
		empty, _ := clockedService(newFakeRepo())
		got, err := empty.KnowledgeFor(context.Background(), "a-9", "", nil)
		require.NoError(t, err)
		require.Nil(t, got)
	})

	t.Run("a failed read is an error, not an empty block", func(t *testing.T) {
		repo.claimsErr = errors.New("pg down")
		defer func() { repo.claimsErr = nil }()
		got, err := svc.KnowledgeFor(context.Background(), "a-1", "111", nil)
		require.Error(t, err)
		require.Nil(t, got)

		repo.claimsErr, repo.checksErr = nil, errors.New("pg down")
		defer func() { repo.checksErr = nil }()
		_, err = svc.KnowledgeFor(context.Background(), "a-1", "111", nil)
		require.Error(t, err, "a claim is never labelled without its recheck")
	})

	t.Run("ranking puts answer first, then verify_first, then lead", func(t *testing.T) {
		r := newFakeRepo()
		s, _ := clockedService(r)
		seedClaim(t, r, "c-1", RelationRunbook, SubjectEstate, EstateSubjectID, `{"url":"https://a.example.com"}`, "*")
		lead := seedClaim(t, r, "c-2", RelationRunbook, SubjectAsset, "a-1", `{"url":"https://b.example.com"}`, "*")
		lead.Status, lead.Proposer = StatusProposed, Proposer{CredentialID: "key:k1"}
		r.rows["c-2"] = lead
		overdue := seedClaim(t, r, "c-3", RelationRunbook, SubjectAsset, "a-1", `{"url":"https://c.example.com"}`, "*")
		overdue.VerifyBy = testNow.Add(-time.Hour)
		r.rows["c-3"] = overdue
		got, err := s.KnowledgeFor(keyCtx(), "a-1", "", nil)
		require.NoError(t, err)
		var order []string
		for _, c := range got.Claims {
			order = append(order, c.ClaimID+":"+c.Use)
		}
		require.Equal(t, []string{"c-1:answer", "c-3:verify_first", "c-2:lead"}, order)
	})
}

func TestKnowledgeFor_WithheldIsSaidOnlyForVisibleClaims(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	seedClaim(t, repo, "c-asset", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`, "111")
	repo.checks["c-asset"] = AnchorCheck{NoteID: "c-asset", State: CheckMissing, CheckedAt: testNow}

	got, err := svc.KnowledgeFor(scopedCtx(t, "111"), "a-1", "111", nil)
	require.NoError(t, err)
	require.Empty(t, got.Claims, "a withheld claim is not listed")
	require.True(t, got.WithheldKnown)
	require.Equal(t, WithheldReason, got.WithheldReason)
	b, _ := json.Marshal(got)
	require.NotContains(t, string(b), "acme/infra")
	require.NotContains(t, string(b), "c-asset")

	for name, ctx := range map[string]context.Context{
		"not in the audience":        scopedCtx(t, "222"),
		"asset account out of scope": scopedCtx(t, "333"),
	} {
		got, err := svc.KnowledgeFor(ctx, "a-1", "111", nil)
		require.NoError(t, err, name)
		require.Nil(t, got, "%s: an invisible claim leaves no trace, not even withheld_known", name)
	}
}

func TestKnowledgeFor_CapsClaimsAndBytes(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	for i := range MaxKnowledgeClaims + 3 {
		seedClaim(t, repo, fmt.Sprintf("c-%02d", i), RelationGroundRule, SubjectEstate, EstateSubjectID, `{"text":"r"}`, "*")
	}
	got, err := svc.KnowledgeFor(context.Background(), "a-1", "", nil)
	require.NoError(t, err)
	require.Len(t, got.Claims, MaxKnowledgeClaims)
	require.True(t, got.Truncated)

	repo = newFakeRepo()
	svc, _ = clockedService(repo)
	for i := range 8 {
		n := seedClaim(t, repo, fmt.Sprintf("c-%02d", i), RelationGroundRule, SubjectEstate, EstateSubjectID, `{"text":"r"}`, "*")
		n.Author = strings.Repeat("x", 1200)
		repo.rows[n.ID] = n
	}
	got, err = svc.KnowledgeFor(context.Background(), "a-1", "", nil)
	require.NoError(t, err)
	b, _ := json.Marshal(got.Claims)
	require.LessOrEqual(t, len(b), MaxKnowledgeBytes+MaxKnowledgeClaims, "the block stays near the byte budget")
	require.Less(t, len(got.Claims), 8)
	require.True(t, got.Truncated)
}

func TestKnowledgeItemShape(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	seedClaim(t, repo, "c-asset", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra","path":"db"}`)
	freshCheck(repo, "c-asset", time.Minute)
	got, err := svc.KnowledgeFor(context.Background(), "a-1", "", nil)
	require.NoError(t, err)
	b, err := json.Marshal(got)
	require.NoError(t, err)
	require.JSONEq(t, `{
	  "known": true,
	  "claims": [{
	    "relation": "deploys_from",
	    "value": {"repo":"acme/infra","path":"db"},
	    "use": "answer",
	    "subject": {"kind":"asset","id":"a-1"},
	    "declared_by": "alice@example.com",
	    "declared_at": "2026-09-30T12:00:00Z",
	    "verify_by": "2026-10-31T12:00:00Z",
	    "check": {"state":"fresh","checked_at":"2026-10-01T11:59:00Z"},
	    "claim_id": "c-asset",
	    "status": "confirmed"
	  }]
	}`, string(b))
}
