//go:build integration

package connector

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The regions a sync excludes round-trip through Postgres and come back on
// the connector list, which is what Posture reads.
func TestPGRepo_ExcludedRegions_AcrossRealPostgres(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	cipher, err := NewCipher(testKey(t))
	require.NoError(t, err)
	svc := NewService(NewPGRepo(pool), cipher)

	created, err := svc.Create(ctx, TypeAWS, "it-excluded-"+time.Now().Format("150405.000000"),
		map[string]string{"role_arn": "arn:aws:iam::1:role/x", "region": "eu-west-1", ConfigKeyExcludedRegions: "ap-east-1"}, "")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", created.ID)
		require.NoError(t, err)
	})

	got, err := svc.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Empty(t, got.ExcludedRegions, "nothing is excluded until a sync records it")

	require.NoError(t, svc.SetExcludedRegions(ctx, created.ID, []string{"ap-east-1"}, []string{"me-south-1"}))
	list, err := svc.List(ctx, true)
	require.NoError(t, err)
	var found bool
	for _, c := range list {
		if c.ID == created.ID {
			found = true
			require.Equal(t, []string{"ap-east-1"}, c.ExcludedRegions)
			require.Equal(t, []string{"me-south-1"}, c.UnreachableRegions)
		}
	}
	require.True(t, found)

	require.NoError(t, svc.SetExcludedRegions(ctx, created.ID, nil, nil))
	got, err = svc.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Empty(t, got.UnreachableRegions, "a region read again is no longer a gap")

	require.Empty(t, got.NotOffered)
	notOffered := []NotOffered{{Region: "ap-south-2", What: "sagemaker models"}, {Region: "ap-southeast-7", What: "rds proxies"}}
	require.NoError(t, svc.SetNotOffered(ctx, created.ID, notOffered))
	got, err = svc.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, notOffered, got.NotOffered)
	list, err = svc.List(ctx, true)
	require.NoError(t, err)
	for _, c := range list {
		if c.ID == created.ID {
			require.Equal(t, notOffered, c.NotOffered, "the list reads it too")
		}
	}
	require.NoError(t, svc.SetNotOffered(ctx, created.ID, nil))
	got, err = svc.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Empty(t, got.NotOffered)

	first := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Microsecond)
	require.NoError(t, svc.RecordUnreachableScopes(ctx, created.ID, []string{"me-south-1", "me-south-1"}, nil, first))
	require.NoError(t, svc.RecordUnreachableScopes(ctx, created.ID, []string{"me-south-1", "ap-east-1"}, []string{"eu-west-1"}, time.Now()))
	runs, err := svc.UnreachableScopes(ctx, created.ID)
	require.NoError(t, err)
	require.True(t, first.Equal(runs["me-south-1"]), "a later unreachable sweep keeps the run's start")
	require.Contains(t, runs, "ap-east-1")
	require.NoError(t, svc.RecordUnreachableScopes(ctx, created.ID, nil, []string{"me-south-1"}, time.Now()))
	runs, err = svc.UnreachableScopes(ctx, created.ID)
	require.NoError(t, err)
	require.NotContains(t, runs, "me-south-1", "a sweep that reaches the region ends its run")
}
