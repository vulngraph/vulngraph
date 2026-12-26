package asset

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A per-sweep read marker is not a change to the resource: its flip must not
// change the content hash and re-check the asset.
func TestContentHash_IgnoresUnhashedMetadataKeys(t *testing.T) {
	a := Asset{ID: "svc", Type: "ecs_service", Metadata: map[string]string{"desired_count": "2", "running_images_complete": "true"}}
	b := a
	b.Metadata = map[string]string{"desired_count": "2", "running_images_complete": "false"}
	c := a
	c.Metadata = map[string]string{"desired_count": "2"}
	require.Equal(t, ContentHash(a), ContentHash(b))
	require.Equal(t, ContentHash(a), ContentHash(c))
	d := a
	d.Metadata = map[string]string{"desired_count": "3", "running_images_complete": "true"}
	require.NotEqual(t, ContentHash(a), ContentHash(d))
	require.Equal(t, "true", a.Metadata["running_images_complete"], "the stored metadata keeps the marker")
}

// The superseded-edge delete names the sources, the edge type, the exact
// (src_id, dst_id) pairs and the sweep cutoff: a version written at or after
// the cutoff, an edge of another type and a live edge of a source in the batch
// all survive.
func TestSupersededEdgeDelete_PinsTypePairsAndCutoff(t *testing.T) {
	before := time.Date(2026, 1, 2, 3, 4, 5, 678, time.FixedZone("x", 3600))
	query, args := supersededEdgeDelete("runs_image", []Edge{
		{SrcID: "svc-a", DstID: "image/old1", EdgeType: "runs_image"},
		{SrcID: "svc-a", DstID: "image/old2", EdgeType: "runs_image"},
		{SrcID: "svc-b", DstID: "image/old1", EdgeType: "runs_image"},
	}, before)
	require.Contains(t, query, "DELETE FROM graph_edges WHERE src_id IN (?, ?) AND edge_type = ?")
	require.Contains(t, query, "AND has(arrayZip(?, ?), (src_id, dst_id)) AND synced_at < fromUnixTimestamp64Nano(toInt64(?))")
	require.NotContains(t, query, "concat")
	// The cutoff keeps its nanoseconds and is zone-free: a whole-second
	// DateTime bound is what ClickHouse 26.8.34's statistics pruning mis-compares.
	require.Equal(t, []any{"svc-a", "svc-b", "runs_image",
		[]string{"svc-a", "svc-a", "svc-b"}, []string{"image/old1", "image/old2", "image/old1"}, int64(1767319445000000678)}, args)
}
