package mcp

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// registerGraphStats registers get_graph_stats: node counts plus the build state of
// GET /api/graph/status, so an agent can tell an empty or draining graph from
// a healthy one.
func (h *Handler) registerGraphStats(stats GraphStats) {
	h.register(tool{
		Name:        "get_graph_stats",
		Annotations: annRead,
		Description: "Returns node counts (assets, IAM roles, repos; assets leaves out the seeded internet and wildcard-secret sentinel nodes, which are not inventory) in the security knowledge graph, whether the graph engine has a completed, non-empty build loaded (ready), and when it was last built (last_built_at, null if never built). " +
			"Also the fields of GET /api/graph/status: state (ready or not_ready), node_count, stale_seconds (seconds since the last build; null if never built) and worker_capacity (the worker's state, reason and limited_since; throttled or capacity_blocked is a limited worker holding work back, so the graph may be draining or behind; " +
			"busy is every slot at its configured cap in use with work waiting its turn, not a limit; waiting counts admissions waiting in process and deferred those returned to the queue; null when not reported). " +
			"While the worker is held at start-up for database migrations the call fails saying so (the operator must run the migrate job). " +
			"Use to gauge graph coverage before running Cypher queries.",
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			hl, err := stats.GraphHealth(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_graph_stats: %w", err)
			}
			if hl.WaitingForMigrations != nil {
				return nil, fmt.Errorf("get_graph_stats: %w", explore.ErrWaitingForMigrations)
			}
			assets, roles, repos, err := stats.NodeCounts(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_graph_stats: %w", err)
			}
			var lastBuilt *time.Time
			if !hl.LastBuiltAt.IsZero() {
				t := hl.LastBuiltAt.UTC()
				lastBuilt = &t
			}
			st := explore.GraphStatusFromHealth(hl)
			return map[string]any{
				"nodes": map[string]int64{
					"assets": assets,
					"roles":  roles,
					"repos":  repos,
				},
				"ready":           hl.Ready,
				"last_built_at":   lastBuilt,
				"state":           st.State,
				"node_count":      st.NodeCount,
				"stale_seconds":   st.StaleSeconds,
				"worker_capacity": st.WorkerCapacity,
			}, nil
		},
	})
}
