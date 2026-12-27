package mcp

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// registerGraphStats registers get_graph_stats: node counts plus the build state of
// GET /api/graph/status, so an agent can tell an empty or draining graph from
// a healthy one.
func (h *Handler) registerGraphStats(stats GraphStats, cypher GraphCypher) {
	h.register(tool{
		Name:        "get_graph_stats",
		Annotations: annRead,
		Description: "Returns node counts (assets, IAM roles, repos; assets leaves out the seeded internet and wildcard-secret sentinel nodes, which are not inventory) in the security knowledge graph, whether the graph engine has a completed, non-empty build loaded (ready), and when it was last built (last_built_at, null if never built). " +
			"Also the fields of GET /api/graph/status: state (ready or not_ready), node_count, stale_seconds (seconds since the last build; null if never built), refresh_interval_seconds (how often a current graph's build time advances: one correlate sweep; null when not reported), behind (stale_seconds is over two refresh intervals, so at least one sweep did not land and graph answers lag the inventory; null when the cadence or build time is unknown, never false for unknown) and worker_capacity (the worker's state, reason and limited_since; throttled or capacity_blocked is a limited worker holding work back, so the graph may be draining or behind; " +
			"busy is every slot at its configured cap in use with work waiting its turn, not a limit; waiting counts admissions waiting in process and deferred those returned to the queue; " +
			"unknown when it cannot be read, including when the answering graph engine runs no sync or enrich work itself: its numbers are then zero and say nothing about those lanes, never that they keep up; null when not reported). " +
			"While the worker is held at start-up for database migrations the call fails saying so (the operator must run the migrate job). " +
			"by_type compares, per asset type, the nodes the graph loaded with the assets in the inventory (loaded null: that type's label is not counted); by_type_known false means it could not be read, with the reason. " +
			"load_rule states which assets the graph holds: " + graphschema.LoadRule + ". " +
			"Use to gauge graph coverage before running Cypher queries." + queryHealthDescription,
		InputSchema: objSchema(map[string]any{
			"query_health": boolProp("also probe the named queries (the Explore library's health)"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			withHealth, err := optionalBool(args, "query_health")
			if err != nil {
				return nil, fmt.Errorf("get_graph_stats: %w", err)
			}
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
			byType, known, reason := h.graphCoverage(ctx, cypher)
			out := map[string]any{
				"load_rule":      graphschema.LoadRule,
				"by_type":        byType,
				"by_type_known":  known,
				"by_type_reason": reason,
				"nodes": map[string]int64{
					"assets": assets,
					"roles":  roles,
					"repos":  repos,
				},
				"ready":                    hl.Ready,
				"last_built_at":            lastBuilt,
				"state":                    st.State,
				"node_count":               st.NodeCount,
				"stale_seconds":            st.StaleSeconds,
				"refresh_interval_seconds": st.RefreshIntervalSeconds,
				"behind":                   st.Behind,
				"worker_capacity":          st.WorkerCapacity,
			}
			if withHealth {
				if err := h.addQueryHealth(ctx, out); err != nil {
					return nil, fmt.Errorf("get_graph_stats: %w", err)
				}
			}
			return out, nil
		},
	})
}

// typeCoverage is one asset type's graph coverage. Loaded is nil when the
// type's label is not counted.
type typeCoverage struct {
	Type      string `json:"type"`
	Loaded    *int64 `json:"loaded"`
	Inventory int64  `json:"inventory"`
}

// graphCoverage compares the graph's nodes per asset type with the
// inventory's. Any read that fails makes the comparison unknown, with why:
// a half-read comparison would show a loaded type as pruned.
func (h *Handler) graphCoverage(ctx context.Context, cypher GraphCypher) ([]typeCoverage, bool, string) {
	if cypher == nil || h.assetSummary == nil {
		return []typeCoverage{}, false, "this server has no graph query or inventory count to compare"
	}
	sum, err := h.assetSummary.Summary(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("mcp: get_graph_stats inventory counts unavailable")
		return []typeCoverage{}, false, "the inventory counts could not be read"
	}
	loaded, counted, err := loadedByType(ctx, cypher)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("mcp: get_graph_stats graph counts unavailable")
		return []typeCoverage{}, false, "the graph's counts could not be read"
	}
	types := map[string]bool{}
	for t := range sum.ByType {
		types[t] = true
	}
	for t := range loaded {
		types[t] = true
	}
	out := make([]typeCoverage, 0, len(types))
	for t := range types {
		c := typeCoverage{Type: t, Inventory: int64(sum.ByType[t])}
		if counted[graphschema.LabelForAssetType(t)] {
			n := loaded[t]
			c.Loaded = &n
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Inventory != out[j].Inventory {
			return out[i].Inventory > out[j].Inventory
		}
		return out[i].Type < out[j].Type
	})
	return out, true, ""
}

// loadedByType counts the graph's nodes per asset type, over every queryable
// label that holds assets: by its type property, or as its one asset type.
// counted names the labels it read. Sentinel nodes are not inventory.
func loadedByType(ctx context.Context, cypher GraphCypher) (map[string]int64, map[string]bool, error) {
	out, counted := map[string]int64{}, map[string]bool{}
	for _, name := range graphschema.QueryableNodeLabels() {
		n, _ := graphschema.NodeLabelByName(name)
		byProp := slices.ContainsFunc(n.Props, func(p graphschema.Prop) bool { return p.Name == "type" })
		var q string
		switch {
		case byProp:
			q = "MATCH (n:" + graphschema.CypherLabel(name) + ") RETURN n.type AS asset_type, count(n) AS c"
		case len(n.AssetTypes) == 1:
			q = "MATCH (n:" + graphschema.CypherLabel(name) + ") RETURN count(n) AS c"
		default:
			continue
		}
		res, err := cypher.RunCypher(ctx, q, 0, 0)
		if err != nil {
			return nil, nil, fmt.Errorf("loadedByType %s: %w", name, err)
		}
		for _, row := range res.Rows {
			t, _ := row["asset_type"].(string)
			if !byProp {
				t = n.AssetTypes[0]
			}
			if t == "" || graphschema.IsSentinelNodeType(t) {
				continue
			}
			n, err := countValue(row["c"])
			if err != nil {
				return nil, nil, fmt.Errorf("loadedByType %s: %w", name, err)
			}
			out[t] += n
		}
		counted[name] = true
	}
	return out, counted, nil
}

// countValue reads a count cell, whatever integer type the engine gave it.
// Any other value is an error: read as 0 it would show a loaded type as
// pruned.
func countValue(v any) (int64, error) {
	switch n := v.(type) {
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	case int32:
		return int64(n), nil
	case uint32:
		return int64(n), nil
	case uint64:
		return int64(n), nil
	case float64:
		return int64(n), nil
	}
	return 0, fmt.Errorf("count cell %v (%T) is not a number", v, v)
}
