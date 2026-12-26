package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func runsImage(src, dst string) asset.Edge {
	return asset.Edge{SrcID: src, SrcType: "ecs_service", DstID: dst, DstType: "container_image", EdgeType: "runs_image"}
}

// An ECS service whose image set is incomplete keeps its earlier deployment's
// runs_image edge in ClickHouse; the graph does not load it as running, and a
// blast walk from the service says its count is a lower bound.
func TestConfirmedEdgesDropSupersededImages(t *testing.T) {
	assets := []asset.Asset{
		{ID: "svc-partial", Type: "ecs_service", Provider: "aws",
			Metadata: map[string]string{graphschema.RunningImageIDsKey: "img-new"}},
		{ID: "svc-full", Type: "ecs_service", Provider: "aws"},
		{ID: "img-new", Type: "container_image", Provider: "aws"},
		{ID: "img-old", Type: "container_image", Provider: "aws"},
	}
	edges := []asset.Edge{
		runsImage("svc-partial", "img-new"),
		runsImage("svc-partial", "img-old"),
		runsImage("svc-full", "img-old"),
	}

	kept := confirmedEdges(assets, edges)
	require.Equal(t, []asset.Edge{runsImage("svc-partial", "img-new"), runsImage("svc-full", "img-old")}, kept,
		"only the incomplete service's unresolved image edge is dropped; a complete set's edges all load")

	adj := buildBlastAdjacency(assets, kept)
	n, lowerBound, err := adj.measure(context.Background(), "svc-partial", 2)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the superseded image adds no reach")
	require.Equal(t, graphschema.BlastUnconfirmedNote, lowerBound, "the dropped edge reads as unknown, never as absent")

	n, lowerBound, err = adj.measure(context.Background(), "svc-full", 2)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Empty(t, lowerBound)

	svc := &Service{}
	svc.blastAdj.Store(adj)
	_, _, expandLower, ok := svc.TryBlastExpand([]string{"svc-partial"})
	require.True(t, ok)
	require.True(t, expandLower)
}

// Through the real sync: the served blast radius of an ECS service with an
// unresolved container counts only the image its latest sweep re-read.
func TestSyncFromSources_SupersededImageAddsNoBlastReach(t *testing.T) {
	s, err := Open(128, 1, "")
	require.NoError(t, err)
	t.Cleanup(s.Close)
	assets := []asset.Asset{
		{ID: "svc", Type: "ecs_service", Provider: "aws", Metadata: map[string]string{graphschema.RunningImageIDsKey: "img-new"}},
		{ID: "img-new", Type: "container_image", Provider: "aws"},
		{ID: "img-old", Type: "container_image", Provider: "aws"},
		{ID: "web", Type: "ec2_instance", Provider: "aws"},
	}
	edges := []asset.Edge{
		runsImage("svc", "img-new"), runsImage("svc", "img-old"),
		{SrcID: "web", SrcType: "ec2_instance", DstID: "img-old", DstType: "container_image", EdgeType: "holds_image"},
	}
	require.NoError(t, s.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))

	n, lowerBound, err := s.BlastRadiusMeasure(t.Context(), "svc", 2)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the earlier deployment's image is not reached as running")
	require.Equal(t, graphschema.BlastUnconfirmedNote, lowerBound)
}

// A source turning unconfirmed changes no node column and may drop no loaded
// edge, yet changes the blast adjacency: the Topo digest must move.
func TestLoadDigestCoversUnconfirmedSources(t *testing.T) {
	complete := []asset.Asset{{ID: "svc", Type: "ecs_service", Provider: "aws"}}
	partial := []asset.Asset{{ID: "svc", Type: "ecs_service", Provider: "aws",
		Metadata: map[string]string{graphschema.RunningImageIDsKey: ""}}}
	a, err := computeLoadDigest(complete, nil, reachOverlay{}, nil, true)
	require.NoError(t, err)
	b, err := computeLoadDigest(partial, nil, reachOverlay{}, nil, true)
	require.NoError(t, err)
	require.NotEqual(t, a.Topo, b.Topo)
}

func TestSyncProjectionKeepsConfirmedByKeys(t *testing.T) {
	for _, e := range graphschema.EdgeTypes {
		if e.ConfirmedBy != "" {
			require.Contains(t, SyncProjection().MetadataKeys, e.ConfirmedBy,
				"%s's ConfirmedBy key must be projected, or every source reads as complete", e.Type)
		}
	}
}
