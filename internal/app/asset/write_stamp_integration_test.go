//go:build integration

package asset

import (
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// A large upsert goes out in several batches, and a later batch can wait for the
// ClickHouse semaphore for minutes. Each batch must take its synced_at when it
// is written, not when the upsert began: readers decide whether a sweep could
// have seen a row from that stamp.
func TestUpsertStampsEachChunkWhenItIsWritten(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	admin, err := db.NewCH(ctx, dsn, 1)
	require.NoError(t, err)
	defer admin.Close()
	database := fmt.Sprintf("test_write_stamp_%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec(ctx, "CREATE DATABASE "+database))
	defer func() { require.NoError(t, admin.Exec(ctx, "DROP DATABASE "+database+" SYNC")) }()
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".assets AS assets"))
	require.NoError(t, admin.Exec(ctx, "CREATE TABLE "+database+".graph_edges AS graph_edges"))

	endpoint, err := url.Parse(dsn)
	require.NoError(t, err)
	endpoint.Path = "/" + database
	ch, err := db.NewCH(ctx, endpoint.String(), 1)
	require.NoError(t, err)
	defer ch.Close()

	// Every stamp request advances the clock an hour: a stamp taken once for the
	// whole upsert would be the same for every chunk.
	base := time.Now().Add(-10 * time.Hour).Truncate(time.Second)
	calls := 0
	repo := NewCHRepo(ch)
	repo.clock = func() time.Time {
		calls++
		return base.Add(time.Duration(calls) * time.Hour)
	}

	const chunks = 3
	n := chunks*dbutil.CHWriteMaxRows - 1
	assets := make([]Asset, n)
	edges := make([]Edge, n)
	for i := range n {
		id := fmt.Sprintf("a-%05d", i)
		assets[i] = Asset{ID: id, Name: id, Type: "load_balancer", Provider: ProviderAWS, LastSeen: base, DiscoveredAt: base}
		edges[i] = Edge{SrcID: id, SrcType: "load_balancer", DstID: "internet", DstType: "internet", EdgeType: "exposed_to_internet"}
	}
	require.NoError(t, repo.UpsertAssets(ctx, assets))
	require.NoError(t, repo.UpsertEdges(ctx, edges))

	distinct := func(query string) int {
		var count uint64
		require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
			if rows.Next() {
				return rows.Scan(&count)
			}
			return nil
		}, query))
		return int(count)
	}
	require.Equal(t, chunks, distinct("SELECT uniqExact(synced_at) FROM assets"), "one stamp per written chunk of assets")
	require.Equal(t, chunks, distinct("SELECT uniqExact(synced_at) FROM graph_edges"), "one stamp per written chunk of edges")
}
