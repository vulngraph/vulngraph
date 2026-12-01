//go:build integration

package asset

import (
	"cmp"
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The restamp probe reads the insert time ClickHouse stored, not the stamp the
// producer supplied: a row whose last_seen is recent but which was written
// long ago must not count as written since.
func TestRestampProbeCountsRowsByWhenTheyWereWritten(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	defer ch.Close()
	admin, err := db.NewCH(ctx, cmp.Or(os.Getenv("TEST_CLICKHOUSE_ADMIN_URL"), os.Getenv("TEST_CLICKHOUSE_URL")), 1)
	require.NoError(t, err)
	defer admin.Close()
	prefix := "restamp-probe-" + uuid.NewString()
	defer func() {
		require.NoError(t, admin.Exec(context.WithoutCancel(ctx), "DELETE FROM assets WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
	}()

	repo := NewCHRepo(ch)
	before := time.Now().Add(-time.Second).Truncate(time.Second)
	ids := []string{prefix + "-a", prefix + "-b"}
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		{ID: ids[0], Type: "ec2_instance", Name: "a", LastSeen: time.Now()},
		{ID: ids[1], Type: "ec2_instance", Name: "b", LastSeen: time.Now().Add(-48 * time.Hour)},
	}))

	n, err := repo.CountAssetsWrittenSince(ctx, append(ids, prefix+"-missing"), before)
	require.NoError(t, err)
	require.Equal(t, 2, n, "both rows were written just now, whatever their last_seen; the missing id is not counted")

	n, err = repo.CountAssetsWrittenSince(ctx, ids, time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.Zero(t, n, "nothing was written after a time in the future")

	n, err = repo.CountAssetsWrittenSince(ctx, nil, before)
	require.NoError(t, err)
	require.Zero(t, n)
}
