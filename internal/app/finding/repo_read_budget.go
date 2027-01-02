package finding

import "context"

// Broad overview reads can hold both the enrichment join and per-finding
// aggregation at once. Spill those operators before the query's memory limit;
// these thresholds do not bound all query memory or promise a latency target.
// The summary has only a low-cardinality outer aggregate, so it can use more
// join headroom. List must retain headroom for its global ID collapse and sort.
func (r *CHRepo) withOverviewBudget(ctx context.Context, joinBytes int64) context.Context {
	return r.ch.WithQuerySettings(ctx, map[string]any{
		"optimize_aggregation_in_order":        1,
		"aggregation_in_order_max_block_bytes": 4 << 20,
		"max_bytes_before_external_group_by":   512 << 20,
		"join_algorithm":                       "grace_hash",
		"max_bytes_in_join":                    joinBytes,
		"grace_hash_join_initial_buckets":      1,
	})
}

// Unfiltered score pages join both full current sets. A merge join avoids
// repartitioning those sets through the hash join's spill files. Keep scoped
// lookups and sweep readers on their existing policy; their smaller join inputs
// do not justify sorting the complete enrichment side.
func (r *CHRepo) withListBudget(ctx context.Context, f Filter) context.Context {
	ctx = r.withOverviewBudget(ctx, 128<<20)
	if !unfilteredScorePage(f) {
		return ctx
	}
	return r.ch.WithQuerySettings(ctx, map[string]any{
		"join_algorithm":                       "full_sorting_merge",
		"max_bytes_before_external_sort":       128 << 20,
		"max_bytes_ratio_before_external_sort": 0,
	})
}

func unfilteredScorePage(f Filter) bool {
	return f.SortByScore && f.Source == "" && f.ResourceID == "" && len(f.ResourceIDs) == 0 && f.CheckID == "" &&
		len(f.CheckIDIn) == 0 && len(f.IDIn) == 0 && f.Category == "" && f.Provider == "" && f.Search == "" &&
		len(f.CVEIn) == 0 && len(f.ResourceAccountIn) == 0 && f.Severity == "" && f.MinScore == 0 &&
		!f.SafeOnly && !f.MustFixOnly && f.MustFixClass == "" && !f.Unenriched && f.Owner == "" && f.Environment == "" &&
		!f.StaleFirst && f.EnrichedBefore.IsZero() && !f.OldestFirst && !f.IncludeResolved &&
		f.DetectedAfter.IsZero() && f.DetectedBefore.IsZero() && !f.LiveOnly
}
