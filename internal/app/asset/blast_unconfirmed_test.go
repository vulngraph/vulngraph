package asset

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The ClickHouse fallback walk follows an ECS service's unconfirmed
// runs_image edge, so a walk holding such a service says its count is not
// exact, as the graph engine does: the two never silently disagree.
func TestBlastRadius_UnconfirmedImagesMarkTheFallbackWalk(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["svc"] = Asset{ID: "svc", Type: "ecs_service", Provider: ProviderAWS,
		Metadata: map[string]string{graphschema.RunningImageIDsKey: "img-new"}}
	repo.assets["svc-full"] = Asset{ID: "svc-full", Type: "ecs_service", Provider: ProviderAWS}
	for _, id := range []string{"img-new", "img-old"} {
		repo.assets[id] = Asset{ID: id, Type: "container_image", Provider: ProviderAWS}
	}
	edge := func(src, dst string) Edge {
		return Edge{SrcID: src, SrcType: "ecs_service", DstID: dst, DstType: "container_image", EdgeType: "runs_image"}
	}
	repo.edges["svc"] = []Edge{edge("svc", "img-new"), edge("svc", "img-old")}
	repo.edges["svc-full"] = []Edge{edge("svc-full", "img-new")}
	svc := NewService(repo)

	br, err := svc.BlastRadius(t.Context(), "svc", 0)
	require.NoError(t, err)
	assert.Equal(t, graphschema.BlastUnconfirmedNote, br.LowerBound)

	br, err = svc.BlastRadius(t.Context(), "svc-full", 0)
	require.NoError(t, err)
	assert.Empty(t, br.LowerBound, "a complete image set is a measurement")
}
