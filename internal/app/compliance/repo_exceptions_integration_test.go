//go:build integration

package compliance

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires a migrated Postgres at TEST_DATABASE_URL (graph migrate).
func TestPGExceptionRepo_Lifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated Postgres")
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := NewPGExceptionRepo(pool)

	res := "it-exc-" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM compliance_exceptions WHERE resource_id = $1", res)
		require.NoError(t, err)
	})
	exp := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Microsecond)
	e, err := repo.Upsert(ctx, Exception{ControlID: "CIS-AWS-5.3", ResourceID: res, Reason: "ingress", CreatedBy: "a@x", ExpiresAt: exp})
	require.NoError(t, err)
	require.False(t, e.CreatedAt.IsZero(), "DB default now() populates created_at")
	require.True(t, exp.Equal(e.ExpiresAt))

	// Upsert on the same (control, resource) replaces it; another control is its own row.
	later := exp.Add(time.Hour)
	_, err = repo.Upsert(ctx, Exception{ControlID: "CIS-AWS-5.3", ResourceID: res, Reason: "ingress, reviewed", CreatedBy: "b@x", ExpiresAt: later})
	require.NoError(t, err)
	_, err = repo.Upsert(ctx, Exception{ControlID: "CIS-AWS-4.1", ResourceID: res, Reason: "other", CreatedBy: "a@x", ExpiresAt: exp})
	require.NoError(t, err)

	all, err := repo.List(ctx)
	require.NoError(t, err)
	var mine []Exception
	for _, x := range all {
		if x.ResourceID == res {
			mine = append(mine, x)
		}
	}
	require.Len(t, mine, 2)
	require.Equal(t, "CIS-AWS-4.1", mine[0].ControlID, "listed by control")
	require.Equal(t, "ingress, reviewed", mine[1].Reason)
	require.Equal(t, "b@x", mine[1].CreatedBy)
	require.True(t, later.Equal(mine[1].ExpiresAt))

	require.NoError(t, repo.Delete(ctx, "CIS-AWS-5.3", res))
	require.ErrorIs(t, repo.Delete(ctx, "CIS-AWS-5.3", res), ErrExceptionNotFound)
}
