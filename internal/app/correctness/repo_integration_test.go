//go:build integration

package correctness

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/db"
)

const pgDSN = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"

// The loop on Postgres: a report is filed, confirmed and pinned; the re-check
// passes it, then a changed answer regresses it back to confirmed.
// Requires `docker compose up` and applied migrations (graph migrate).
func TestCorrectness_LifecycleOnPostgres(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	subject := "it-lb-" + uuid.NewString()
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM correctness_reports WHERE subject_id = $1", subject)
	})

	assets := &fakeAssets{present: map[string]bool{subject: true}, tier: "internet"}
	svc := NewService(NewPGRepo(pool), Sources{Assets: assets}).WithLimiters(allowAll{}, allowAll{})
	viewer := auth.ContextWithUser(ctx, auth.User{ID: "u-it-" + uuid.NewString(), Email: "v@example.com", Role: auth.RoleViewer})
	admin := auth.ContextWithUser(ctx, auth.User{ID: "u-it-admin", Email: "a@example.com", Role: auth.RoleAdmin})

	r, err := svc.Report(viewer, NewReport{SubjectKind: SubjectAsset, SubjectID: subject, Claim: "not exposed",
		Expected: "internet-facing", Links: []string{"https://example.com/evidence"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"https://example.com/evidence"}, r.Links)

	_, err = svc.Move(admin, r.ID, StatusConfirmed, "seen live", "")
	require.NoError(t, err)
	_, err = svc.Move(admin, r.ID, StatusVerifying, "", "")
	require.ErrorIs(t, err, ErrWrongState)

	c, err := svc.Pin(admin, NewTruthCase{ReportID: r.ID, Probe: "asset_exposure_tier", Field: "exposure_tier", Predicate: PredEquals, Expected: "internet"})
	require.NoError(t, err)
	_, err = svc.Pin(admin, NewTruthCase{ReportID: r.ID, Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	require.ErrorIs(t, err, ErrWrongState, "one truth case per report")

	repo := NewPGRepo(pool)
	o := evaluate(ctx, svc.src, c)
	require.Equal(t, ResultPass, o.Result)
	saved, regressed, err := repo.RecordRun(ctx, c.ID, o, svc.now())
	require.NoError(t, err)
	assert.False(t, regressed)
	assert.Equal(t, CasePassing, saved.State)
	assert.Equal(t, "internet", saved.Expected)

	assets.tier = "internal"
	o = evaluate(ctx, svc.src, c)
	saved, regressed, err = repo.RecordRun(ctx, c.ID, o, svc.now())
	require.NoError(t, err)
	assert.True(t, regressed)
	assert.Equal(t, CaseRegressed, saved.State)
	require.Len(t, saved.History, 2)

	got, tc, err := svc.Get(viewer, r.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusConfirmed, got.Status, "a regression sends the report back to confirmed")
	assert.Equal(t, 1, got.Regressions)
	require.NotNil(t, tc)
	assert.Equal(t, ResultFail, tc.LastResult)

	before, err := repo.CheckedVersion(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = repo.MarkVersionChecked(ctx, before, svc.now()) })
	require.NoError(t, repo.MarkVersionChecked(ctx, "it-version", svc.now()))
	v, err := repo.CheckedVersion(ctx)
	require.NoError(t, err)
	assert.Equal(t, "it-version", v)
}
