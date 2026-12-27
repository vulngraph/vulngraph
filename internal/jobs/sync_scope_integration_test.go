//go:build integration

package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/db"
)

// The Postgres store keeps the contract the in-memory one is held to
// (scopeStoreContract): the SQL, not a fake, is what production runs.
func TestScopeStoreContract_Postgres(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	created, err := conns.Create(ctx, connector.TypeAWS, "scope-it-"+time.Now().Format("150405.000000"),
		map[string]string{"role_arn": "arn:aws:iam::123456789012:role/r", "region": "eu-west-1"}, "")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), "DELETE FROM connectors WHERE id = $1", created.ID) })

	scopeStoreContract(t, scopeRunsFor(pool), created.ID, time.Now().UnixNano()%1_000_000_000)

	// A deferred run is noted with its count in a row, keeps what the last
	// finished sync noted, and leaves the sync status and times alone; the
	// next finished sync replaces the note and resets the count.
	at := time.Now()
	require.NoError(t, conns.RecordSyncNoted(ctx, created.ID, nil, "bedrock agentcore not fully read", at, false, true, ""))
	before, err := conns.Get(ctx, created.ID)
	require.NoError(t, err)
	require.NoError(t, conns.NoteScopeRunDeferred(ctx, created.ID, "no scope job ran within the run's budget (3 scopes); deferred"))
	require.NoError(t, conns.NoteScopeRunDeferred(ctx, created.ID, "no scope job ran within the run's budget (3 scopes); deferred"))
	after, err := conns.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, "no scope job ran within the run's budget (3 scopes); deferred (2 in a row); the last finished sync noted: bedrock agentcore not fully read", after.SyncError)
	require.Equal(t, before.SyncStatus, after.SyncStatus, "a deferral is not a sync outcome")
	require.Equal(t, before.PartialStreak, after.PartialStreak)
	require.Equal(t, before.LastSuccessAt, after.LastSuccessAt)

	require.NoError(t, conns.RecordSyncNoted(ctx, created.ID, nil, "", time.Now(), false, false, ""))
	require.NoError(t, conns.NoteScopeRunDeferred(ctx, created.ID, "no scope job ran within the run's budget (3 scopes); deferred"))
	reset, err := conns.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, "no scope job ran within the run's budget (3 scopes); deferred (1 in a row)", reset.SyncError, "a finished sync resets the count")
}
