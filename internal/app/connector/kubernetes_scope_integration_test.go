//go:build integration

package connector

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

// Even concurrent registration and replacement must choose one owner. The
// decisive tests run against the unique constraint and ON CONFLICT predicate.
func TestKubernetesScopePostgres(t *testing.T) {
	ctx := t.Context()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated Postgres")
	}
	pool, err := db.NewPool(ctx, dsn, 10)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	prefix := "k8s-scope-" + uuid.NewString()
	scope := prefix + "/prod"
	cipher, err := NewCipher(testKey(t))
	require.NoError(t, err)
	svc := NewService(NewPGRepo(pool), cipher)
	t.Cleanup(func() {
		_, err := pool.Exec(context.Background(), "DELETE FROM connectors WHERE name LIKE $1", prefix+"%")
		require.NoError(t, err)
		_, err = pool.Exec(context.Background(), "DELETE FROM kubernetes_inventory_scopes WHERE scope=$1", scope)
		require.NoError(t, err)
	})
	race := func() Connector {
		t.Helper()
		var pair [2]Connector
		var errs [2]error
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range pair {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				pair[i], errs[i] = svc.Create(ctx, TypeKubernetes, prefix+uuid.NewString(), map[string]string{"cluster_name": scope}, "")
			}()
		}
		close(start)
		wg.Wait()
		var winner Connector
		var conflicts int
		for i, err := range errs {
			if errors.Is(err, ErrKubernetesScopeConflict) {
				conflicts++
				continue
			}
			require.NoError(t, err)
			winner = pair[i]
		}
		require.Equal(t, 1, conflicts)
		require.NotEmpty(t, winner.ID)
		var rows int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM connectors WHERE name LIKE $1", prefix+"%").Scan(&rows))
		require.Equal(t, 1, rows, "a refused create rolls back the connector row too")
		return winner
	}
	a := race()
	require.NoError(t, svc.VerifyKubernetesInventory(ctx, a, scope, "physical-a"))
	require.NoError(t, svc.Delete(ctx, a.ID))
	replacement := race()
	require.ErrorIs(t, svc.VerifyKubernetesInventory(ctx, replacement, scope, "physical-b"), ErrKubernetesScopeConflict)
	require.NoError(t, svc.VerifyKubernetesInventory(ctx, replacement, scope, "physical-a"))
}

// The migration retains unverified evidence but neither the finding-resolution
// path nor the retirement worker may consume it until a new proof supersedes it.
func TestQuarantinedKubernetesDeletionRequiresNewProof(t *testing.T) {
	ctx := t.Context()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated Postgres")
	}
	pool, err := db.NewPool(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	r := NewPGRepo(pool)
	owner, pod := uuid.NewString(), "pod-"+uuid.NewString()
	_, err = pool.Exec(ctx, "INSERT INTO asset_deletions(asset_id,connector_id,deleted_at,kubernetes_scope_unverified) VALUES ($1,$2,now(),true)", pod, owner)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(context.Background(), "DELETE FROM asset_deletions WHERE asset_id=$1", pod)
		require.NoError(t, err)
	})
	for _, want := range []bool{false, true} {
		if want {
			confirmed, err := r.RecordAssetDeletions(ctx, owner, []string{pod}, time.Now().UTC())
			require.NoError(t, err)
			require.Equal(t, []string{pod}, confirmed)
		}
		evidence, err := r.AssetDeletions(ctx, []string{pod})
		require.NoError(t, err)
		_, exists := evidence[pod]
		require.Equal(t, want, exists)
		pending, err := r.PendingAssetRetirements(ctx, 1000)
		require.NoError(t, err)
		_, exists = pending[pod]
		require.Equal(t, want, exists)
	}
}
