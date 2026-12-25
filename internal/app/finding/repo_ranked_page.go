package finding

import (
	"context"
	"fmt"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// rankedPageCandidates is the smallest raw prefix the shortcut samples.
const rankedPageCandidates = 128

// Every current (score,id) pair is also a stored row, and a stored row that
// satisfies the request's enrichment predicates is visible to the scan below.
// The highest stored pairs therefore bound every unseen current pair. A
// candidate counts only if its LATEST row satisfies the predicates with the
// sampled score: match_score is -1 for a row that fails them, so an older
// passing version, a duplicate or an orphan can only exhaust the sample, never
// place a finding. Rows that disagree at the latest timestamp are reported as
// ambiguous and left to the ordinary reader so selection does not introduce a
// new tie-breaking policy. The result is always one row: sampled is the size
// of the scan, which tells a short page from an exhausted table.
const rankedPageKeys = `WITH raw_prefix AS MATERIALIZED (
 SELECT id,score FROM finding_enrichment WHERE %[1]s %[2]s
 ORDER BY score DESC,id DESC LIMIT ?
), latest_scores AS MATERIALIZED (
 SELECT id,argMax(match_score,(enriched_at,match_score)) AS rank_score,
 argMax(match_score,(enriched_at,-match_score)) AS low_score FROM (
  SELECT id,enriched_at,if(%[1]s,toInt16(score),toInt16(-1)) AS match_score
  FROM finding_enrichment WHERE id IN (SELECT id FROM raw_prefix)
 ) GROUP BY id
), open_findings AS (
 SELECT id,argMax(resolved_at,synced_at) AS latest_resolved FROM findings
 WHERE id IN (SELECT id FROM raw_prefix) GROUP BY id
 HAVING latest_resolved<toDateTime('2000-01-01 00:00:00')
)
SELECT (SELECT count() FROM raw_prefix) AS sampled,
 (SELECT countIf(rank_score!=low_score) FROM latest_scores) AS ambiguous,
 arrayMap(p->p.2,arrayReverseSort(groupArray((s.rank_score,s.id)))) AS ids
FROM latest_scores s INNER JOIN open_findings f ON s.id=f.id
WHERE (s.id,s.rank_score) IN (SELECT id,toInt16(score) FROM raw_prefix)`

// rankedPositiveScore is the scan predicate of a request with no enrichment
// filter. Findings that were never enriched rank at score 0 without a stored
// row, so only the positive scores of such a request can be proven here.
const rankedPositiveScore = "score>0"

// rankedPlan is how one request uses the ranked shortcut.
type rankedPlan struct {
	limit      int    // the effective page size to fill
	candidates int    // stored (score,id) rows to sample
	match      string // row predicate over finding_enrichment columns
	args       []any  // match's bind values
	// exhaustible: every finding the request can return has a stored row that
	// satisfies match, so a sample smaller than candidates is the whole answer.
	exhaustible bool
}

// rankedMatch is the request's enrichment-side filters as a predicate on one
// stored row. It must name the same columns and values as listKeyProjectionQuery
// and routingHaving, which evaluate them on the latest row. Each predicate is
// false on the all-defaults row a finding without enrichment gets from the
// full query's join, so a filtered request cannot return such a finding.
func rankedMatch(f Filter) (string, []any) {
	var (
		conds []string
		args  []any
	)
	if f.MinScore > 0 {
		conds = append(conds, "score >= ?")
		args = append(args, f.MinScore)
	}
	if f.SafeOnly {
		conds = append(conds, "safety_class = 'safe'")
	}
	if f.MustFixOnly {
		conds = append(conds, "must_fix_class = 'must_fix'")
	}
	if f.MustFixClass != "" {
		conds = append(conds, "must_fix_class = ?")
		args = append(args, storedMustFixClass(f.MustFixClass))
	}
	switch {
	case f.Owner == OwnerUnowned:
		conds = append(conds, "owner_source = 'none'")
	case f.Owner != "":
		c, a := ownerCond("owner_team", f)
		conds = append(conds, c)
		args = append(args, a...)
	}
	if f.Environment != "" {
		conds = append(conds, "environment = ?")
		args = append(args, f.Environment)
	}
	return strings.Join(conds, " AND "), args
}

// rankedPagePlan reports whether f can use the ranked shortcut, and if so how.
// A score-ordered page of open findings qualifies when its only filters are
// columns of the enrichment row that carries the score; filters on the
// findings table (source, severity, resource, check, dates, resolved state)
// are not visible to the scan and decline. The page size is the effective one,
// so a request without ?limit= (what the web UI sends) is eligible like an
// explicit small limit. Any sample at least as large as the page is correct;
// the slack only decides how often stale versions, duplicates and resolved
// rows exhaust it and force the full query. The sample is at most
// 2*DefaultLimit ids, which the two id-keyed lookups prune on like ByIDs does
// for a page.
func rankedPagePlan(f Filter) (rankedPlan, bool) {
	unfiltered := f
	unfiltered.MinScore, unfiltered.SafeOnly, unfiltered.MustFixOnly, unfiltered.MustFixClass = 0, false, false, ""
	unfiltered.Owner, unfiltered.Environment = "", ""
	if !unfilteredScorePage(unfiltered) {
		return rankedPlan{}, false
	}
	limit := effectiveLimit(f.Limit)
	plan := rankedPlan{limit: limit, candidates: max(rankedPageCandidates, 2*limit), match: rankedPositiveScore}
	if match, args := rankedMatch(f); match != "" {
		plan.match, plan.args, plan.exhaustible = match, args, true
	}
	return plan, true
}

// rankedPageResult decides what a validated sample proves. ids are the
// candidates whose latest state is open, satisfies the request and still has
// the sampled score, best first. A full page of them is exact: every unseen
// current pair ranks at or below the sample's last row. So is a short page when
// the plan is exhaustible and the scan returned fewer rows than it asked for,
// because it then saw every stored row that can match. Anything else proves
// nothing about the next candidates or the zero-score tail: the caller must use
// the full query.
func rankedPageResult(plan rankedPlan, sampled, ambiguous int, ids []string) ([]string, bool) {
	switch {
	case ambiguous > 0:
		return nil, false
	case len(ids) >= plan.limit:
		return ids[:plan.limit], true
	case plan.exhaustible && sampled < plan.candidates:
		return ids, true
	default:
		return nil, false
	}
}

// rankedListKeys proves a page from a prefix of stored scores or declines the
// shortcut. Removing orphan/resolved candidates cannot displace a valid
// candidate with a lower-ranked unseen row.
func (r *CHRepo) rankedListKeys(ctx context.Context, f Filter) ([]string, bool, error) {
	plan, ok := rankedPagePlan(f)
	if !ok {
		return nil, false, nil
	}
	args := append([]any{}, plan.args...)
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
	args = append(append(args, plan.candidates), plan.args...)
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
	var (
		sampled, ambiguous uint64
		ids                []string
		found              bool
	)
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&sampled, &ambiguous, &ids); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			found = true
		}
		return rows.Err()
	}, fmt.Sprintf(rankedPageKeys, plan.match, cursor), args...)
	if err != nil {
		return nil, false, fmt.Errorf("rankedListKeys: %w", err)
	}
	if !found {
		return nil, false, nil
	}
	// Both counts are bounded by the sample size, at most 2*DefaultLimit.
	ids, complete := rankedPageResult(plan, int(sampled), int(ambiguous), ids) //nolint:gosec // see above
	return ids, complete, nil
}
