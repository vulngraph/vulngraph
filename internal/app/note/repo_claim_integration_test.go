//go:build integration

package note

import (
	"context"
	"encoding/json"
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

	notes, err := svc.ForSubject(ctx, SubjectAsset, assetID)
	require.NoError(t, err)
	require.Len(t, notes, 1, "claims are not plain notes")
	require.Equal(t, plain.ID, notes[0].ID)

	claims, err := repo.ListClaims(ctx, []Subject{{SubjectAsset, assetID}, {SubjectAccount, account}, {SubjectEstate, EstateSubjectID}}, time.Now())
	require.NoError(t, err)
	ids := map[string]bool{}
	for _, c := range claims {
		ids[c.ID] = true
	}
	require.True(t, ids[deploys.ID] && ids[team.ID] && ids[rule.ID])
	require.False(t, ids[plain.ID])

	byRelation, err := svc.ListByRelation(ctx, RelationAccountableTeam, SubjectAccount, account)
	require.NoError(t, err)
	require.Len(t, byRelation, 1)
	require.Equal(t, UseAnswer, byRelation[0].Use)

	t.Run("recheck listing pages by id and covers only checked relations on assets", func(t *testing.T) {
		got, err := svc.ClaimsToRecheck(ctx, "00000000-0000-0000-0000-000000000000", 100000)
		require.NoError(t, err)
		var found bool
		for i, c := range got {
			require.True(t, NeedsCheck(c))
			if i > 0 {
				require.Less(t, got[i-1].ID, c.ID)
			}
			found = found || c.ID == deploys.ID
			require.NotEqual(t, team.ID, c.ID, "an account claim is not rechecked")
		}
		require.True(t, found)
		after, err := svc.ClaimsToRecheck(ctx, deploys.ID, 100000)
		require.NoError(t, err)
		for _, c := range after {
			require.Greater(t, c.ID, deploys.ID)
		}
	})

	t.Run("checks round trip and replace", func(t *testing.T) {
		checks, err := svc.Checks(ctx, []string{deploys.ID})
		require.NoError(t, err)
		require.Empty(t, checks)

		at := time.Now().UTC().Truncate(time.Millisecond)
		require.NoError(t, svc.SaveCheck(ctx, AnchorCheck{NoteID: deploys.ID, BaselineFingerprint: "b", CurrentFingerprint: "b", State: CheckFresh, CheckedAt: at}))
		checks, err = svc.Checks(ctx, []string{deploys.ID, team.ID})
		require.NoError(t, err)
		require.Len(t, checks, 1)
		require.Equal(t, CheckFresh, checks[deploys.ID].State)
		require.True(t, checks[deploys.ID].ChangedAt.IsZero())

		require.NoError(t, svc.SaveCheck(ctx, AnchorCheck{NoteID: deploys.ID, BaselineFingerprint: "b", CurrentFingerprint: "c", State: CheckChanged, Reason: "moved", CheckedAt: at, ChangedAt: at}))
		checks, err = svc.Checks(ctx, []string{deploys.ID})
		require.NoError(t, err)
		require.Equal(t, CheckChanged, checks[deploys.ID].State)
		require.WithinDuration(t, at, checks[deploys.ID].ChangedAt, time.Millisecond)

		err = svc.SaveCheck(ctx, AnchorCheck{NoteID: deploys.ID, State: "bogus", CheckedAt: at})
		require.Error(t, err, "the state check constraint holds")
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
