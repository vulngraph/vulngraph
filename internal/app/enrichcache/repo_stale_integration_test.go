//go:build integration

package enrichcache

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations. A band-scoped stale
// listing returns only the stale findings whose stored verdict is in that
// band; no band lists every stale finding; a finding on the current logic is
// never listed.
func TestPGRepo_StaleLogicIDsByBand(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := NewPGRepo(pool)
	prefix := "it-stale-band-" + time.Now().Format("150405.000000") + "-"
	rows := []struct{ id, band, version string }{
		{prefix + "a", "page", "v0-old"},
		{prefix + "b", "monitor", "v0-old"},
		{prefix + "c", "high", "v0-old"},
		{prefix + "d", "page", LogicVersion},
	}
	for _, r := range rows {
		_, err := pool.Exec(ctx, `INSERT INTO enrich_cache (finding_id, input_fp, score_band, logic_version) VALUES ($1, 'fp', $2, $3)`, r.id, r.band, r.version)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM enrich_cache WHERE finding_id LIKE $1`, prefix+"%")
	})

	mine := func(band string) []string {
		ids, err := repo.StaleLogicIDs(ctx, band, prefix, 1000)
		require.NoError(t, err)
		var out []string
		for _, id := range ids {
			if strings.HasPrefix(id, prefix) {
				out = append(out, id)
			}
		}
		return out
	}
	require.Equal(t, []string{prefix + "a"}, mine("page"), "the page band lists only its stale finding, never the current one")
	require.Equal(t, []string{prefix + "c"}, mine("high"))
	require.Equal(t, []string{prefix + "a", prefix + "b", prefix + "c"}, mine(""), "no band lists every stale finding")

	v, err := repo.LogicVersionOf(ctx, prefix+"a")
	require.NoError(t, err)
	require.Equal(t, "v0-old", v)
	_, err = repo.LogicVersionOf(ctx, prefix+"missing")
	require.ErrorIs(t, err, ErrNotFound)
}
