package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The adjacency that holds a workflow's runners is rebuilt only when the
// load digest's Topo half moves, so each runner state must hash apart: a
// workflow that gains a self-hosted job, or loses its lint, re-reads as a
// floor on the engine as it does on ClickHouse. The row order never matters.
func TestLoadDigest_WorkflowRunnersAreTopo(t *testing.T) {
	digest := func(meta map[string]string) uint64 {
		t.Helper()
		assets := []asset.Asset{
			{ID: "wf", Type: "github_workflow", Provider: "github", Metadata: meta},
			{ID: "repo", Type: "github_repo", Provider: "github"},
		}
		d, err := computeLoadDigest(assets, nil, reachOverlay{}, nil, true)
		require.NoError(t, err)
		reversed, err := computeLoadDigest([]asset.Asset{assets[1], assets[0]}, nil, reachOverlay{}, nil, true)
		require.NoError(t, err)
		require.Equal(t, d.Topo, reversed.Topo, "order-independent")
		return d.Topo
	}
	hosted := digest(map[string]string{graphschema.WorkflowSelfHostedJobsKey: "[]"})
	selfHosted := digest(map[string]string{graphschema.WorkflowSelfHostedJobsKey: `["build"]`})
	unread := digest(nil)
	require.NotEqual(t, hosted, selfHosted)
	require.NotEqual(t, hosted, unread)
	require.NotEqual(t, selfHosted, unread)
}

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
			adj := buildBlastAdjacency(assets, edges, asset.TargetGates(assets))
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
