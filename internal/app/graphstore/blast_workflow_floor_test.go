package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The engine's walk decides a GitHub workflow's floor by the runners it was
// loaded with, as the ClickHouse walk does: a job on a self-hosted runner, or
// runners not read, is a floor; GitHub-hosted runners only are a measurement.
// The key reaches the engine only because the sync projection carries it.
func TestBlastAdjacency_WorkflowFloorFollowsItsRunners(t *testing.T) {
	require.Subset(t, SyncProjection().MetadataKeys, graphschema.BlastLowerBoundMetadataKeys())
	for name, tc := range map[string]struct {
		meta map[string]string
		want string
	}{
		"self-hosted":        {map[string]string{graphschema.WorkflowSelfHostedJobsKey: `["build"]`}, graphschema.BlastWorkflowRunnerNote},
		"runners not read":   {nil, graphschema.BlastWorkflowRunnerNote},
		"GitHub-hosted only": {map[string]string{graphschema.WorkflowSelfHostedJobsKey: "[]"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			assets := []asset.Asset{
				{ID: "wf", Type: "github_workflow", Provider: "github", Metadata: tc.meta},
				{ID: "tok", Type: "github_app_token_scope", Provider: "github"},
			}
			edges := []asset.Edge{{SrcID: "wf", SrcType: "github_workflow", DstID: "tok", DstType: "github_app_token_scope", EdgeType: "github_workflow_token"}}
			adj := buildBlastAdjacency(assets, edges)
			_, lowerBound, err := adj.measure(context.Background(), "wf", 2)
			require.NoError(t, err)
			require.Equal(t, tc.want, lowerBound)
			svc := &Service{}
			svc.blastAdj.Store(adj)
			seed, ok := svc.BlastSeed("wf")
			require.True(t, ok)
			require.Equal(t, tc.want, asset.BlastLowerBoundOf([]asset.Asset{seed}), "the walk's seed carries the runners its floor reads")
		})
	}
}
