package finding

import (
	"context"
	"fmt"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// rankedPageCandidates is the smallest raw prefix the shortcut samples.
const rankedPageCandidates = 128

// Every current positive score is also a stored (score,id) pair. The highest
// raw pairs therefore bound every unseen current pair. A prefix is exact
// when enough distinct open IDs still have their sampled score. Old versions,
// duplicates and orphans can exhaust the sample, in which case List falls
// back. Conflicting scores at the latest timestamp are left to the ordinary
// reader so selection does not introduce a new tie-breaking policy.
const rankedPageKeys = `WITH raw_prefix AS MATERIALIZED (
 SELECT id,score FROM finding_enrichment WHERE score>0 %s
 ORDER BY score DESC,id DESC LIMIT ?
), latest_scores AS MATERIALIZED (
 SELECT id,argMax(score,(enriched_at,score)) AS rank_score,
 argMax(score,(enriched_at,-toInt16(score))) AS low_score FROM finding_enrichment
 WHERE id IN (SELECT id FROM raw_prefix) GROUP BY id
), open_findings AS (
 SELECT id,argMax(resolved_at,synced_at) AS latest_resolved FROM findings
 WHERE id IN (SELECT id FROM raw_prefix) GROUP BY id
 HAVING latest_resolved<toDateTime('2000-01-01 00:00:00')
)
SELECT s.id FROM latest_scores s INNER JOIN open_findings f ON s.id=f.id
WHERE (SELECT countIf(rank_score!=low_score) FROM latest_scores)=0
 AND (s.id,s.rank_score) IN (SELECT id,score FROM raw_prefix)
ORDER BY s.rank_score DESC,s.id DESC LIMIT ?`

// rankedPagePlan reports whether f can use the ranked shortcut, and if so the
// page size it must fill and how many raw (score,id) rows to sample for it.
// The page size is the effective one, so a request without ?limit= (what the
// web UI sends) is eligible like an explicit small limit. Any sample at least
// as large as the page is correct; the slack only decides how often stale
// versions, duplicates and resolved rows exhaust it and force the full query.
// The sample is at most 2*DefaultLimit ids, which the two id-keyed lookups
// prune on like ByIDs does for a page.
func rankedPagePlan(f Filter) (limit, candidates int, ok bool) {
	if !unfilteredScorePage(f) {
		return 0, 0, false
	}
	limit = effectiveLimit(f.Limit)
	return limit, max(rankedPageCandidates, 2*limit), true
}

// rankedListKeys proves a full positive-score prefix or declines the shortcut.
// Removing orphan/resolved candidates cannot displace a valid candidate with a
// lower-ranked unseen row. Fewer than limit valid rows proves nothing about the
// next candidates or the zero-score tail: the caller must use the full query.
func (r *CHRepo) rankedListKeys(ctx context.Context, f Filter) ([]string, bool, error) {
	limit, candidates, ok := rankedPagePlan(f)
	if !ok {
		return nil, false, nil
	}
	var args []any
	cursor := ""
	if f.Cursor != "" {
		c, err := decodeCursor(f.Cursor, true)
		if err != nil {
			return nil, false, err
		}
		if c.score == 0 {
			return nil, false, nil
		}
		cursor = "AND (score,id)<(?,?)"
		args = append(args, c.score, c.id)
	}
	args = append(args, candidates, limit)
	qCtx := r.ch.WithQuerySettings(ctx, map[string]any{
		"enable_shared_storage_snapshot_in_query": 1,
		"enable_materialized_cte":                 1,
		"optimize_aggregation_in_order":           1,
		"aggregation_in_order_max_block_bytes":    4 << 20,
		"max_bytes_before_external_group_by":      512 << 20,
		"max_block_size":                          4096,
		"join_algorithm":                          "hash",
		"max_bytes_in_join":                       128 << 20,
	})
	var ids []string
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, fmt.Sprintf(rankedPageKeys, cursor), args...)
	if err != nil {
		return nil, false, fmt.Errorf("rankedListKeys: %w", err)
	}
	if len(ids) != limit {
		return nil, false, nil
	}
	return ids, true, nil
}
