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
func TestPGRepo_ClaimLifecycle(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	repo := NewPGRepo(pool)
	svc := NewService(repo)
	suffix := time.Now().Format("150405.000000")
	assetID, account := "it-asset-"+suffix, "it-acct-"+suffix
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM notes WHERE subject_id = ANY($1)", []string{assetID, account, EstateSubjectID + "-" + suffix})
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "DELETE FROM notes WHERE subject_kind = 'estate' AND author = $1", "it-"+suffix)
		require.NoError(t, err)
	})
	declare := func(relation, kind, id, value string, audience ...string) Note {
		n, err := svc.Add(ctx, NewNote{
			SubjectKind: kind, SubjectID: id, Author: "it-" + suffix, Relation: relation, Value: json.RawMessage(value),
			Audience: audience, ExpiresAt: time.Now().Add(30 * 24 * time.Hour),
		})
		require.NoError(t, err)
		return n
	}

	plain, err := svc.Add(ctx, NewNote{SubjectKind: SubjectAsset, SubjectID: assetID, Body: "plain", Author: "it-" + suffix, ExpiresAt: time.Now().Add(time.Hour)})
	require.NoError(t, err)
	require.Equal(t, RelationNote, plain.Relation, "an existing-style note defaults to relation note")
	require.JSONEq(t, `{}`, string(plain.Value))
	require.Empty(t, plain.Audience)
	require.True(t, plain.VerifyBy.IsZero())
	require.Empty(t, plain.ContentHash)

	deploys := declare(RelationDeploysFrom, SubjectAsset, assetID, `{"repo":"acme/infra","path":"db"}`, account, "*")
	require.Equal(t, RelationDeploysFrom, deploys.Relation)
	require.JSONEq(t, `{"repo":"acme/infra","path":"db"}`, string(deploys.Value))
	require.Equal(t, []string{"*"}, deploys.Audience)
	require.WithinDuration(t, time.Now().Add(30*24*time.Hour), deploys.VerifyBy, time.Minute)
	require.Len(t, deploys.ContentHash, 64)
	team := declare(RelationAccountableTeam, SubjectAccount, account, `{"team":"payments"}`, account)
	rule := declare(RelationGroundRule, SubjectEstate, EstateSubjectID, `{"text":"two reviewers"}`, "*")
	environment := declare(RelationEnvironment, SubjectAccount, account, `{"label":"customer-dedicated","tier":"prod"}`, account)

	notes, err := svc.ForSubject(ctx, SubjectAsset, assetID)
	require.NoError(t, err)
	require.Len(t, notes, 1, "claims are not plain notes")
	require.Equal(t, plain.ID, notes[0].ID)

	claims, err := repo.ListClaims(ctx, []Subject{{SubjectAsset, assetID}, {SubjectAccount, account}, {SubjectEstate, EstateSubjectID}}, time.Now(), "")
	require.NoError(t, err)
	ids := map[string]bool{}
	for _, c := range claims {
		ids[c.ID] = true
	}
	require.True(t, ids[deploys.ID] && ids[team.ID] && ids[rule.ID] && ids[environment.ID])
	require.False(t, ids[plain.ID])

	byRelation, err := svc.ListByRelation(ctx, RelationAccountableTeam, SubjectAccount, account)
	require.NoError(t, err)
	require.Len(t, byRelation, 1)
	require.Equal(t, UseVerifyFirst, byRelation[0].Use, "an account-level checked relation is verify_first until its account check exists")
	byEnvironment, err := svc.ListByRelation(ctx, RelationEnvironment, SubjectAccount, account)
	require.NoError(t, err)
	require.Len(t, byEnvironment, 1)
	require.Equal(t, UseAnswer, byEnvironment[0].Use)

	t.Run("recheck listing puts never-checked claims first, then the oldest check", func(t *testing.T) {
		long := time.Now().Add(time.Hour)
		got, err := svc.ClaimsToRecheck(ctx, long, 100000)
		require.NoError(t, err)
		var found, foundTeam bool
		for _, c := range got {
			require.True(t, NeedsCheck(c))
			found = found || c.ID == deploys.ID
			foundTeam = foundTeam || c.ID == team.ID
		}
		require.True(t, found)
		require.True(t, foundTeam, "an account claim of a checked relation is rechecked")

		at := time.Now().UTC().Truncate(time.Millisecond)
		require.NoError(t, svc.SaveCheck(ctx, AnchorCheck{NoteID: deploys.ID, State: CheckFresh, CheckedAt: at}))
		got, err = svc.ClaimsToRecheck(ctx, at, 100000)
		require.NoError(t, err)
		for _, c := range got {
			require.NotEqual(t, deploys.ID, c.ID, "a claim checked at or after the run start is left out")
		}
		got, err = svc.ClaimsToRecheck(ctx, at.Add(time.Second), 100000)
		require.NoError(t, err)
		var last time.Time
		var seenChecked bool
		for _, c := range got {
			chk, err := svc.Checks(ctx, []string{c.ID})
			require.NoError(t, err)
			if ck, ok := chk[c.ID]; ok {
				seenChecked = true
				require.False(t, ck.CheckedAt.Before(last), "least recently checked first")
				last = ck.CheckedAt
			} else {
				require.False(t, seenChecked, "never-checked claims come before every checked one")
			}
		}
	})

	t.Run("claims page newest first through the returned cursor, with equal timestamps", func(t *testing.T) {
		pageSubject := "it-page-" + suffix
		t.Cleanup(func() {
			_, err := pool.Exec(ctx, "DELETE FROM notes WHERE subject_id = $1", pageSubject)
			require.NoError(t, err)
		})
		var want []string
		for i := range 5 {
			n := declare(RelationGroundRule, SubjectAsset, pageSubject, fmt.Sprintf(`{"text":"r%d"}`, i))
			want = append(want, n.ID)
		}
		// Three rows share one created_at, so the cursor must break the tie on id.
		_, err := pool.Exec(ctx, "UPDATE notes SET created_at = $2 WHERE id = ANY($1) ", want[:3], time.Now().Add(-time.Hour).UTC().Truncate(time.Second))
		require.NoError(t, err)

		var got []string
		cursor := ""
		for pages := 0; ; pages++ {
			require.Less(t, pages, 10)
			rows, next, err := svc.ListClaims(ctx, SubjectAsset, pageSubject, cursor, 2)
			require.NoError(t, err, "the first page, with no cursor, must not reach a uuid cast")
			for _, r := range rows {
				got = append(got, r.ID)
			}
			if next == "" {
				break
			}
			cursor = next
		}
		require.ElementsMatch(t, want, got, "no gap")
		seen := map[string]bool{}
		for _, id := range got {
			require.False(t, seen[id], "no duplicate")
			seen[id] = true
		}
	})

	t.Run("search filters by relation, subject kind, subject id and full text, never plain notes", func(t *testing.T) {
		search := func(f ClaimFilter) map[string]bool {
			got, err := repo.SearchClaims(ctx, f, time.Now(), 1000)
			require.NoError(t, err)
			out := map[string]bool{}
			for _, c := range got {
				require.True(t, c.IsClaim())
				out[c.ID] = true
			}
			return out
		}
		require.True(t, search(ClaimFilter{Relations: []string{RelationDeploysFrom}, SubjectID: assetID})[deploys.ID])
		require.False(t, search(ClaimFilter{Relations: []string{RelationGroundRule}, SubjectID: assetID})[deploys.ID])
		require.True(t, search(ClaimFilter{SubjectKinds: []string{SubjectAccount}, SubjectID: account})[team.ID])
		require.False(t, search(ClaimFilter{SubjectKinds: []string{SubjectEstate}, SubjectID: account})[team.ID])
		require.False(t, search(ClaimFilter{SubjectID: assetID})[plain.ID])
		require.True(t, search(ClaimFilter{SubjectID: assetID, Text: "infra"})[deploys.ID], "a repo is found by one of its words")
		require.True(t, search(ClaimFilter{SubjectID: assetID, Text: "acme/infra db"})[deploys.ID], "every word must match")
		require.False(t, search(ClaimFilter{SubjectID: assetID, Text: "acme other"})[deploys.ID])
		require.True(t, search(ClaimFilter{Relations: []string{RelationGroundRule}, Text: "reviewers"})[rule.ID])
		require.False(t, search(ClaimFilter{Relations: []string{RelationGroundRule}, Text: "'; DROP TABLE notes; --"})[rule.ID])
		scoped := func(accounts ...string) ClaimFilter {
			return ClaimFilter{SubjectID: account, Scoped: true, ScopeAccounts: accounts, AudienceAny: append([]string{AudienceAll}, accounts...)}
		}
		require.True(t, search(scoped(account))[team.ID], "audience holds the account and the account is in scope")
		require.False(t, search(scoped("it-other-" + suffix))[team.ID], "another account's credential is outside the audience")
		got, err := repo.SearchClaims(ctx, ClaimFilter{SubjectID: assetID}, time.Now().Add(365*24*time.Hour), 1000)
		require.NoError(t, err)
		require.Empty(t, got, "an expired claim is not found")
	})

	t.Run("checks round trip and replace", func(t *testing.T) {
		at := time.Now().UTC().Truncate(time.Millisecond)
		require.NoError(t, svc.SaveCheck(ctx, AnchorCheck{NoteID: deploys.ID, State: CheckFresh, CheckedAt: at, ChangedAt: at}))
		checks, err := svc.Checks(ctx, []string{deploys.ID, team.ID})
		require.NoError(t, err)
		require.Len(t, checks, 1)
		require.Equal(t, CheckFresh, checks[deploys.ID].State)

		require.NoError(t, svc.SaveCheck(ctx, AnchorCheck{NoteID: deploys.ID, State: CheckContradicted, Reason: "moved", CheckedAt: at, ChangedAt: at}))
		checks, err = svc.Checks(ctx, []string{deploys.ID})
		require.NoError(t, err)
		require.Equal(t, CheckContradicted, checks[deploys.ID].State)
		require.WithinDuration(t, at, checks[deploys.ID].ChangedAt, time.Millisecond)

		require.NoError(t, svc.SaveCheck(ctx, AnchorCheck{NoteID: deploys.ID, State: CheckUnobserved, CheckedAt: at, ChangedAt: at}))
		checks, err = svc.Checks(ctx, []string{deploys.ID})
		require.NoError(t, err)
		require.Equal(t, CheckUnobserved, checks[deploys.ID].State)

		require.Error(t, svc.SaveCheck(ctx, AnchorCheck{NoteID: deploys.ID, State: "changed", CheckedAt: at}), "the state check constraint holds")
	})

	t.Run("claims are capped apart from notes", func(t *testing.T) {
		capSubject := "it-cap-" + suffix
		t.Cleanup(func() {
			_, err := pool.Exec(ctx, "DELETE FROM notes WHERE subject_id = $1", capSubject)
			require.NoError(t, err)
		})
		for i := range MaxActivePerSubject {
			_, err := svc.Add(ctx, NewNote{SubjectKind: SubjectAsset, SubjectID: capSubject, Body: fmt.Sprint(i), Author: "it-" + suffix, ExpiresAt: time.Now().Add(time.Hour)})
			require.NoError(t, err)
		}
		_, err := svc.Add(ctx, NewNote{SubjectKind: SubjectAsset, SubjectID: capSubject, Body: "x", Author: "it-" + suffix, ExpiresAt: time.Now().Add(time.Hour)})
		require.ErrorIs(t, err, ErrTooManyNotes)
		_, err = svc.Add(ctx, NewNote{SubjectKind: SubjectAsset, SubjectID: capSubject, Author: "it-" + suffix, Relation: RelationRunbook,
			Value: json.RawMessage(`{"url":"https://a.example.com"}`), ExpiresAt: time.Now().Add(time.Hour)})
		require.NoError(t, err, "a full subject of notes still takes a claim")
	})

	t.Run("deleting a claim deletes its check", func(t *testing.T) {
		require.NoError(t, svc.Delete(ctx, deploys.ID, "it"))
		checks, err := svc.Checks(ctx, []string{deploys.ID})
		require.NoError(t, err)
		require.Empty(t, checks)
	})

	t.Run("the relation and subject constraints hold", func(t *testing.T) {
		_, err := pool.Exec(ctx, `INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at, relation)
			VALUES ('asset', $1, '', 'x', 'person', 'confirmed', now() + interval '1 hour', 'owner')`, assetID)
		require.Error(t, err)
		_, err = pool.Exec(ctx, `INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at)
			VALUES ('user', $1, 'x', 'x', 'person', 'confirmed', now() + interval '1 hour')`, assetID)
		require.Error(t, err)
	})
}
