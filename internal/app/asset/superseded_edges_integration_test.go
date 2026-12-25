//go:build integration

package asset

import (
	"context"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
//
// RetireSupersededEdges deletes exactly the named (src, dst) edges of the named
// type older than the cutoff: the current image's edge, an edge of another
// type between the same nodes, another source's edge to the same image, and a
// version written after the cutoff all survive.
func TestCHRepo_RetireSupersededEdges(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	p := "it-superseded-" + time.Now().Format("150405.000000") + "-"
	svcA, svcB := p+"svc-a", p+"svc-b"
	oldImg, newImg := p+"image/old", p+"image/new"
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE graph_edges DELETE WHERE src_id IN (?, ?)", svcA, svcB)
	})
	edge := func(src, dst, typ string) Edge {
		return Edge{SrcID: src, SrcType: "ecs_service", DstID: dst, DstType: "container_image", EdgeType: typ}
	}
	require.NoError(t, repo.UpsertEdges(ctx, []Edge{
		edge(svcA, oldImg, "runs_image"), edge(svcA, newImg, "runs_image"),
		edge(svcA, oldImg, "runs_container"), edge(svcB, oldImg, "runs_image"),
	}))
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	cutoff := time.Now()

	require.NoError(t, repo.RetireSupersededEdges(ctx, []Edge{edge(svcA, oldImg, "runs_image")}, cutoff))

	left := map[string]bool{}
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var src, dst, typ string
			if err := rows.Scan(&src, &dst, &typ); err != nil {
				return err
			}
			left[src+">"+dst+">"+typ] = true
		}
		return rows.Err()
	}, "SELECT src_id, dst_id, edge_type FROM graph_edges WHERE src_id IN (?, ?)", svcA, svcB))
	require.False(t, left[svcA+">"+oldImg+">runs_image"], "the superseded edge is gone")
	require.True(t, left[svcA+">"+newImg+">runs_image"], "the current image's edge stays")
	require.True(t, left[svcA+">"+oldImg+">runs_container"], "another edge type stays")
	require.True(t, left[svcB+">"+oldImg+">runs_image"], "another source's edge to the same image stays")

	// A version written at or after the cutoff is a newer sighting and stays.
	require.NoError(t, repo.UpsertEdges(ctx, []Edge{edge(svcA, oldImg, "runs_image")}))
	require.NoError(t, repo.RetireSupersededEdges(ctx, []Edge{edge(svcA, oldImg, "runs_image")}, cutoff))
	var n uint64
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		if rows.Next() {
			return rows.Scan(&n)
		}
		return rows.Err()
	}, "SELECT count() FROM graph_edges WHERE src_id = ? AND dst_id = ? AND edge_type = 'runs_image'", svcA, oldImg))
	require.Equal(t, uint64(1), n)
}
