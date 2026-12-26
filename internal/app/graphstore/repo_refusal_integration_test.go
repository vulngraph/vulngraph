//go:build integration

package graphstore

import (
	"cmp"
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// TestPGRefusalRepo_RoundTrip: the pending refusal survives a write and a read
// exactly, a second save replaces the one row, and a clear leaves none pending.
func TestPGRefusalRepo_RoundTrip(t *testing.T) {
	ctx := context.Background()
	dsn := cmp.Or(os.Getenv("GRAPH_TEST_PG_DSN"), "postgres://graph:graph@localhost:5432/graph?sslmode=disable")
	pool, err := db.NewPool(ctx, dsn, db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	repo := NewPGRefusalRepo(pool)
	require.NoError(t, repo.ClearRefusal(ctx))
	defer func() { _ = repo.ClearRefusal(ctx) }()

	_, ok, err := repo.LoadRefusal(ctx)
	require.NoError(t, err)
	require.False(t, ok)

	rec := refusalRecord{
		Shape:         fidelityShape{Assets: 100, TotalEdges: 200, ByType: map[string]int{"has_role": 200}},
		DeclineStreak: 2,
		RefusedUnix:   1_700_000_000,
		Reason:        "test reason",
	}
	require.NoError(t, repo.SaveRefusal(ctx, rec))
	rec.DeclineStreak = 3
	require.NoError(t, repo.SaveRefusal(ctx, rec))
	got, ok, err := repo.LoadRefusal(ctx)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, rec, got)

	require.NoError(t, repo.ClearRefusal(ctx))
	_, ok, err = repo.LoadRefusal(ctx)
	require.NoError(t, err)
	assert.False(t, ok)
}
