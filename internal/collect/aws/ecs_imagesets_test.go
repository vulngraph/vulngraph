package aws

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// Only a service whose running images all resolved claims its runs_image set
// complete; an unread or unresolved one keeps its stored edges.
func TestECSImageSetsComplete(t *testing.T) {
	assets := []asset.Asset{
		{ID: "svc-read", Type: "ecs_service", Metadata: map[string]string{ecsRunningImagesComplete: "true"}},
		{ID: "svc-pending", Type: "ecs_service", Metadata: map[string]string{ecsRunningImagesComplete: "false"}},
		{ID: "svc-unread", Type: "ecs_service", Metadata: map[string]string{}},
		{ID: "cluster", Type: "ecs_cluster", Metadata: map[string]string{ecsRunningImagesComplete: "true"}},
	}
	var res collect.Result
	ecsImageSetsComplete(&res, assets)
	require.Equal(t, []collect.EdgeSet{{SrcID: "svc-read", EdgeType: "runs_image"}}, res.CompleteEdgeSets)
}
