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
}
