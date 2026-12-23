package mcp

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// A worker held for migrations is named to the agent, with the operator
// action, instead of "tool execution failed" on every graph tool.
func TestGetGraphStats_WorkerWaitingForMigrationsSaysSo(t *testing.T) {
	wait := &explore.MigrationWait{Pending: []string{"clickhouse 34<35"}, Since: time.Now()}
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil,
		fakeGraphStats{health: explore.GraphHealth{WaitingForMigrations: wait}}, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	resp := rpc(t, h, toolCall(t, "get_graph_stats", map[string]any{}))
	requireToolError(t, resp)
	require.Equal(t, explore.WaitingForMigrationsMessage, toolErrorText(t, resp))
}

func TestRunCypher_WorkerWaitingForMigrationsSaysSo(t *testing.T) {
	err := fmt.Errorf("EngineRPCRepo.RunCypher: RPC /internal/graph/cypher: %w", explore.ErrWaitingForMigrations)
	h := cypherHandler(erringCypher{err})
	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": "MATCH (a:Asset) RETURN a LIMIT 1"}))
	requireToolError(t, resp)
	require.Equal(t, explore.WaitingForMigrationsMessage, toolErrorText(t, resp))
}

type waitingGraph struct{ fakeGraph }

func (waitingGraph) Run(context.Context, explore.GraphQuerySpec) (explore.Result, error) {
	return explore.Result{}, fmt.Errorf("EngineRPCRepo.Neighbors: %w", explore.ErrWaitingForMigrations)
}

func TestGraphQuery_WorkerWaitingForMigrationsSaysSo(t *testing.T) {
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, waitingGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	resp := rpc(t, h, toolCall(t, "graph_query", map[string]any{"question": "what is exposed"}))
	requireToolError(t, resp)
	require.Equal(t, explore.WaitingForMigrationsMessage, toolErrorText(t, resp))
}
