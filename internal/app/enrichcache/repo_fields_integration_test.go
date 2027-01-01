//go:build integration

package enrichcache

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations. The stale queries
// select by the stored per-field versions and keys exactly as StaleFields
// and PlanFor do (ADR 116): a must-fix bump scoped to GuardDuty lists only
// the GuardDuty rows stored before it (and a row with no stored key), a
// dependents bump lists every row for the backfill and none for a re-score,
// a full enrichment stores its key's versions, and a backfill marks only its
// field.
func TestPGRepo_FieldVersionsSelectOnlyRowsInScope(t *testing.T) {
	withFields(t, baselineFields())
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := NewPGRepo(pool)
	prefix := "it-fields-" + time.Now().Format("150405.000000") + "-"
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM enrich_cache WHERE finding_id LIKE $1`, prefix+"%")
	})
	put := func(id string, k Key) {
		require.NoError(t, repo.Upsert(ctx, Entry{FindingID: prefix + id, InputFP: "fp", ScoreBand: "monitor", EnrichedAt: time.Now(), Key: k}))
	}
	// Stored on the baseline: written by a full enrichment before the bump.
	put("gd", guardduty)
	put("cov", coverage)
	put("pkg", pkg)
	put("cspm", cspm)
	// Written before per-field versions and keys existed.
	_, err = pool.Exec(ctx, `INSERT INTO enrich_cache (finding_id, input_fp, score_band, logic_version) VALUES ($1, 'fp', 'page', $2)`, prefix+"legacy", LogicVersion)
	require.NoError(t, err)
	// On another global version: always a re-score.
	_, err = pool.Exec(ctx, `INSERT INTO enrich_cache (finding_id, input_fp, score_band, logic_version, source) VALUES ($1, 'fp', 'high', 'v37', 'cspm')`, prefix+"old")
	require.NoError(t, err)

	mine := func(ids []string) []string {
		var out []string
		for _, id := range ids {
			if strings.HasPrefix(id, prefix) {
				out = append(out, strings.TrimPrefix(id, prefix))
			}
		}
		return out
	}
	stale := func() []string {
		ids, err := repo.StaleLogicIDs(ctx, "", prefix, 1000)
		require.NoError(t, err)
		return mine(ids)
	}
	backfill := func() []string {
		ids, err := repo.BackfillIDs(ctx, FieldDependents, prefix, 1000)
		require.NoError(t, err)
		return mine(ids)
	}
	require.Equal(t, []string{"old"}, stale(), "on the baseline only the other global version is stale")
	require.Empty(t, backfill())

	base := Fields
	withFields(t, bumped(base, FieldMustFix, threatFix))
	require.Equal(t, []string{"cov", "gd", "legacy", "old"}, stale(),
		"a GuardDuty must-fix bump re-scores the GuardDuty rows, and the row with no key, only")
	require.Empty(t, backfill(), "a re-scored field's bump needs no backfill")
	put("gd", guardduty)
	require.Equal(t, []string{"cov", "legacy", "old"}, stale(), "a re-score stores the bumped version")
	sl, key, err := repo.StoredLogic(ctx, prefix+"gd")
	require.NoError(t, err)
	require.Equal(t, guardduty, key)
	require.Equal(t, LogicVersion+"+must_fix.2", scoreLogicOf(sl, key).Version)

	withFields(t, bumped(base, FieldDependents, Scope{All: true}))
	require.Equal(t, []string{"gd", "old"}, stale(),
		"a backfilled field's bump re-scores nothing; gd holds a must-fix version this logic does not have (a rollback)")
	put("gd", guardduty)
	require.Equal(t, []string{"old"}, stale())
	require.Equal(t, []string{"cov", "cspm", "legacy", "pkg"}, backfill(),
		"it backfills every row on the current global version but the one just re-scored")
	n, err := repo.CountBackfill(ctx, FieldDependents)
	require.NoError(t, err)
	require.GreaterOrEqual(t, n, 4)

	require.NoError(t, repo.MarkBackfilled(ctx, FieldDependents, 2, []string{prefix + "cspm", prefix + "legacy", prefix + "old"}))
	require.Equal(t, []string{"cov", "pkg"}, backfill())
	sl, _, err = repo.StoredLogic(ctx, prefix+"legacy")
	require.NoError(t, err)
	want := baselineVersions()
	want[FieldDependents] = 2
	require.Equal(t, want, sl.Versions, "a pre-version row takes the baseline, then the backfilled version")
	sl, _, err = repo.StoredLogic(ctx, prefix+"old")
	require.NoError(t, err)
	require.Empty(t, sl.Versions, "a row on another global version is left for its re-score")
	require.Equal(t, []string{"old"}, stale())
}

// Requires `docker compose up` and applied migrations. A row written before
// keys were is in every bump's scope until the change gate, finding it
// current, records its key: only with the fingerprint it was found current
// under, and only once.
func TestPGRepo_RecordKeyTakesALegacyRowOutOfOtherScopes(t *testing.T) {
	withFields(t, baselineFields())
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := NewPGRepo(pool)
	id := "it-key-" + time.Now().Format("150405.000000")
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM enrich_cache WHERE finding_id = $1`, id) })
	_, err = pool.Exec(ctx, `INSERT INTO enrich_cache (finding_id, input_fp, score_band, logic_version) VALUES ($1, 'fp-1', 'high', $2)`, id, LogicVersion)
	require.NoError(t, err)
	withFields(t, bumped(Fields, FieldMustFix, threatFix))
	isStale := func() bool {
		ids, err := repo.StaleLogicIDs(ctx, "", id[:len(id)-1], 1000)
		require.NoError(t, err)
		return slices.Contains(ids, id)
	}
	require.True(t, isStale(), "an unknown key is in the GuardDuty bump's scope")

	require.NoError(t, repo.RecordKey(ctx, id, cspm, "fp-other"))
	require.True(t, isStale(), "a fingerprint that moved since records nothing")
	require.NoError(t, repo.RecordKey(ctx, id, cspm, "fp-1"))
	require.False(t, isStale(), "a CSPM finding is out of a GuardDuty bump's scope")
	sl, key, err := repo.StoredLogic(ctx, id)
	require.NoError(t, err)
	require.Equal(t, cspm, key)
	require.Equal(t, VersionsFor(cspm), sl.Versions)
	require.NoError(t, repo.RecordKey(ctx, id, guardduty, "fp-1"))
	_, key, err = repo.StoredLogic(ctx, id)
	require.NoError(t, err)
	require.Equal(t, cspm, key, "a stored key is never overwritten")
}
