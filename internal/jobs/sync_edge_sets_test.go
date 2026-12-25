package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

type fakeEdgeSetStore struct {
	stored  []asset.Edge
	retired []asset.Edge
	before  time.Time
}

func (f *fakeEdgeSetStore) EdgesOutBatch(_ context.Context, srcIDs []string, edgeType string) ([]asset.Edge, error) {
	want := map[string]bool{}
	for _, id := range srcIDs {
		want[id] = true
	}
	var out []asset.Edge
	for _, e := range f.stored {
		if want[e.SrcID] && e.EdgeType == edgeType {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeEdgeSetStore) RetireSupersededEdges(_ context.Context, edges []asset.Edge, before time.Time) error {
	f.retired = append(f.retired, edges...)
	f.before = before
	return nil
}

func ecsRunsImage(src, dst string) asset.Edge {
	return asset.Edge{SrcID: src, SrcType: "ecs_service", DstID: dst, DstType: "container_image", EdgeType: "runs_image"}
}

// A redeployed ECS service runs one image; the 13 images of its earlier
// deployments must stop being linked as running. A service whose image set
// was not proven complete keeps every stored edge.
func TestRetireSupersededEdges_OnlyTheCurrentDeploymentStays(t *testing.T) {
	store := &fakeEdgeSetStore{stored: []asset.Edge{
		ecsRunsImage("svc-a", "image/new"), ecsRunsImage("svc-a", "image/old1"), ecsRunsImage("svc-a", "image/old2"),
		ecsRunsImage("svc-b", "image/old1"),
	}}
	res := collect.Result{Edges: []asset.Edge{ecsRunsImage("svc-a", "image/new")}}
	res.MarkEdgeSetComplete("svc-a", "runs_image")
	before := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	n, err := retireSupersededEdges(context.Background(), store, res, before)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.ElementsMatch(t, []asset.Edge{ecsRunsImage("svc-a", "image/old1"), ecsRunsImage("svc-a", "image/old2")}, store.retired)
	require.Equal(t, before, store.before)
}

// A service with no running task runs no image: a complete, empty set retires
// every stored edge.
func TestRetireSupersededEdges_EmptyCompleteSetRetiresAll(t *testing.T) {
	store := &fakeEdgeSetStore{stored: []asset.Edge{ecsRunsImage("svc-a", "image/old")}}
	var res collect.Result
	res.MarkEdgeSetComplete("svc-a", "runs_image")
	n, err := retireSupersededEdges(context.Background(), store, res, time.Now())
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestRetireSupersededEdges_NoClaimRetiresNothing(t *testing.T) {
	store := &fakeEdgeSetStore{stored: []asset.Edge{ecsRunsImage("svc-a", "image/old")}}
	n, err := retireSupersededEdges(context.Background(), store, collect.Result{}, time.Now())
	require.NoError(t, err)
	require.Zero(t, n)
	require.Empty(t, store.retired)
}
