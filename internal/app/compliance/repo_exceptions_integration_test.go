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
	const lb = "aws-alb-internet-facing"
	exp := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Microsecond)
	e, err := repo.Upsert(ctx, Exception{ControlID: "CIS-AWS-5.3", CheckID: lb, ResourceID: res, Reason: "ingress", CreatedBy: "a@x", ExpiresAt: exp})
	require.NoError(t, err)
	require.False(t, e.CreatedAt.IsZero(), "DB default now() populates created_at")
	require.True(t, exp.Equal(e.ExpiresAt))

	// Re-marking the same (control, check, resource) moves the reason and expiry
	// and keeps who marked it first and when; another check or control is its own row.
	later := exp.Add(time.Hour)
	again, err := repo.Upsert(ctx, Exception{ControlID: "CIS-AWS-5.3", CheckID: lb, ResourceID: res, Reason: "ingress, reviewed", CreatedBy: "b@x", ExpiresAt: later})
	require.NoError(t, err)
	require.Equal(t, "a@x", again.CreatedBy)
	require.True(t, e.CreatedAt.Equal(again.CreatedAt))
	_, err = repo.Upsert(ctx, Exception{ControlID: "CIS-AWS-5.3", CheckID: "aws-ec2-public-ip", ResourceID: res, Reason: "other check", CreatedBy: "a@x", ExpiresAt: exp})
	require.NoError(t, err)
	_, err = repo.Upsert(ctx, Exception{ControlID: "CIS-AWS-4.1", CheckID: "aws-ec2-public-ip", ResourceID: res, Reason: "other", CreatedBy: "a@x", ExpiresAt: exp})
	require.NoError(t, err)

	got, err := repo.Get(ctx, "CIS-AWS-5.3", lb, res)
	require.NoError(t, err)
	require.Equal(t, "ingress, reviewed", got.Reason)
	require.True(t, later.Equal(got.ExpiresAt))
	_, err = repo.Get(ctx, "CIS-AWS-5.3", "nope", res)
	require.ErrorIs(t, err, ErrExceptionNotFound)

	all, err := repo.List(ctx)
	require.NoError(t, err)
	var mine []Exception
	for _, x := range all {
		if x.ResourceID == res {
			mine = append(mine, x)
		}
	}
	require.Len(t, mine, 3)
	require.Equal(t, "CIS-AWS-4.1", mine[0].ControlID, "listed by control, then check")
	require.Equal(t, lb, mine[1].CheckID)

	require.NoError(t, repo.Delete(ctx, "CIS-AWS-5.3", lb, res))
	require.ErrorIs(t, repo.Delete(ctx, "CIS-AWS-5.3", lb, res), ErrExceptionNotFound)
}
