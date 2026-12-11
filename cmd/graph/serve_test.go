package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/mcp"
)

// With no worker RPC, graphStatsSource must return an interface that is nil
// to `== nil`, not an interface holding a nil pointer. MCP registers
// get_graph_stats on `stats != nil` and then calls NodeCounts on it, so a
// typed nil turns a graph-off deployment into a panicking tool.
func TestGraphStatsSource_NilWithoutTheWorkerRPC(t *testing.T) {
	var ladybugRepo *explore.LadybugRPCRepo
	var stats mcp.GraphStats = graphStatsSource(ladybugRepo)
	// Deliberately `== nil` and not require.Nil: require.Nil reflects into the
	// interface and reports a nil pointer as nil, so it passes for exactly the
	// typed-nil value this test exists to reject.
	require.True(t, stats == nil,
		"a typed-nil interface passes MCP's registration guard and then panics on call")
	repo := &explore.LadybugRPCRepo{}
	require.Same(t, repo, graphStatsSource(repo))
}
