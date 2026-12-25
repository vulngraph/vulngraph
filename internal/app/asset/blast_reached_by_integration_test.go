//go:build integration

package asset

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The reached-by SQL reads each edge from the end an attacker arrives at: a
// forward edge onto the target from its source, a reverse one
// (exposed_to_internet, sg_allows_from) from its destination. It is checked
// against the stored edges in both directions filtered by the walk's own
// direction rules, and a hand-written expectation.
func TestEdgesForReachedByReadsEachEdgeFromItsAttackerEnd(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	prefix := "reached-by-" + uuid.NewString()
	defer func() {
		require.NoError(t, ch.Exec(ctx, "DELETE FROM graph_edges WHERE startsWith(src_id,?) OR startsWith(dst_id,?) SETTINGS mutations_sync=1", prefix, prefix))
	}()
	repo := NewCHRepo(ch)
	target, internet := prefix+"-fn", prefix+"-internet"
	reader := Edge{SrcID: prefix + "-role", DstID: target, EdgeType: "accesses_secret"}
	exposed := Edge{SrcID: target, DstID: internet, EdgeType: "exposed_to_internet"}
	ingress := Edge{SrcID: target, DstID: prefix + "-sg", EdgeType: "sg_allows_from"}
	onward := Edge{SrcID: target, DstID: prefix + "-secret", EdgeType: "accesses_secret"}
	require.NoError(t, repo.UpsertEdges(ctx, []Edge{reader, exposed, ingress, onward}))

	got, err := repo.EdgesForReachedBy(ctx, []string{target})
	require.NoError(t, err)

	in, err := repo.EdgesTo(ctx, []string{target})
	require.NoError(t, err)
	out, err := repo.EdgesFrom(ctx, []string{target})
	require.NoError(t, err)
	var want []Edge
	for _, e := range in {
		if attackFollowsOut(e.EdgeType) {
			want = append(want, e)
		}
	}
	for _, e := range out {
		if attackFollowsIn(e.EdgeType) {
			want = append(want, e)
		}
	}
	require.ElementsMatch(t, want, got)

	types := map[string]string{}
	for _, e := range got {
		types[e.EdgeType+">"+e.DstID] = e.SrcID
	}
	require.Equal(t, reader.SrcID, types["accesses_secret>"+target], "a forward edge onto the target is read from its source")
	require.Contains(t, types, "exposed_to_internet>"+internet, "the internet reaches an exposed target")
	require.Contains(t, types, "sg_allows_from>"+ingress.DstID, "the security group an ingress rule admits reaches it")
	require.NotContains(t, types, "accesses_secret>"+onward.DstID, "what the target reaches does not reach it")
}
