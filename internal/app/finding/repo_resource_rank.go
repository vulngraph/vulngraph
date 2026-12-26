package finding

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// RankSelect narrows and orders the resources-with-findings ranking behind the
// Assets page's risk and finding-count sorts and its risk filters. The zero
// value is RiskiestResources: every resource with an open finding, worst score
// first.
type RankSelect struct {
	KEV      bool   // only resources with an open known-exploited finding
	MustFix  bool   // only resources with an open finding classed must_fix
	Band     string // only resources whose worst finding is in this score band
	MinScore uint8  // only resources whose worst finding scores at least this
	ByCount  bool   // order by open finding count, then worst score
	// TypesIn and TypesNotIn narrow the ranking to resources whose asset row
	// has (or has not) one of these types: the Assets page's kind tab or type
	// filter. Unscoped, the estate-wide window holds a tab's share of it only,
	// and its other scored resources fall behind unscored ones.
	TypesIn    []string
	TypesNotIn []string
	Limit      int
}

// RankedResource is one resource of the ranking, with the signals the filters
// select on.
type RankedResource struct {
	ResourceRisk
	HasKEV  bool
	MustFix bool
}

// rankResources is riskiestResources with the KEV and must-fix signals beside
// the rollup, so the filters are HAVING clauses on the same aggregation. %s is
// the type scope (rankScopeCond, "" for the whole estate), %s the HAVING
// clause (always at least "1") and %s the ORDER BY. The inner alias is
// inner_score, as in riskiestResources, to avoid ClickHouse error 184.
// unscored counts the findings with no enrichment row: under join_use_nulls=0
// (the ClickHouse default, which nothing here overrides) an unmatched
// right-side id is the empty string, and a finding id never is.
const rankResources = `SELECT resource_id,
		count() AS cnt, max(inner_score) AS max_score, argMax(worst_band, inner_score) AS worst_band,
		max(inner_kev) AS has_kev, max(inner_must_fix) AS has_must_fix,
		countIf(fe.id = '') AS unscored
	FROM (
		SELECT id, resource_id
		FROM findings
		WHERE resource_id != '' AND ` + NotAlertOnlyCond + `%s
		GROUP BY source, id, resource_id
		HAVING argMax(resolved_at, synced_at) < toDateTime('2000-01-01 00:00:00')
	) legacy
	LEFT JOIN (
		SELECT id,
			argMax(score, enriched_at)                          AS inner_score,
			argMax(score_band, enriched_at)                     AS worst_band,
			argMax(known_exploited, enriched_at)                AS inner_kev,
			toUInt8(argMax(must_fix_class, enriched_at) = 'must_fix') AS inner_must_fix
		FROM finding_enrichment GROUP BY id
	) fe ON legacy.id = fe.id
	GROUP BY resource_id
	HAVING %s
	ORDER BY %s
	LIMIT ?`

// rankQuery builds the ranking's SQL and args from sel. Pure, so the clause
// for each selection is testable without a database.
func rankQuery(sel RankSelect) (string, []any) {
	scope, args := rankScopeCond(sel)
	having := []string{"1"}
	if sel.KEV {
		having = append(having, "has_kev = 1")
	}
	if sel.MustFix {
		having = append(having, "has_must_fix = 1")
	}
	if sel.Band != "" {
		having = append(having, "worst_band = ?")
		args = append(args, sel.Band)
	}
	if sel.MinScore > 0 {
		having = append(having, "max_score >= ?")
		args = append(args, sel.MinScore)
	}
	order := "max_score DESC, cnt DESC, resource_id DESC"
	if sel.ByCount {
		order = "cnt DESC, max_score DESC, resource_id DESC"
	}
	return fmt.Sprintf(rankResources, scope, strings.Join(having, " AND "), order), append(args, sel.Limit)
}

// rankScopeCond restricts the ranked findings to resources whose asset row
// carries a scoped type. Any stored version's type is read (no FINAL, and the
// type is the table's leading key column): the list intersects the ranking
// with the live inventory afterwards, so a type an asset has left only keeps
// a candidate that intersection drops.
func rankScopeCond(sel RankSelect) (string, []any) {
	var conds []string
	var args []any
	if len(sel.TypesIn) > 0 {
		ph, a := dbutil.CHIn(sel.TypesIn)
		conds = append(conds, "type IN ("+ph+")")
		args = append(args, a...)
	}
	if len(sel.TypesNotIn) > 0 {
		ph, a := dbutil.CHIn(sel.TypesNotIn)
		conds = append(conds, "type NOT IN ("+ph+")")
		args = append(args, a...)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return "\n\t\t\tAND resource_id IN (SELECT id FROM assets WHERE " + strings.Join(conds, " AND ") + ")", args
}

// RankResources returns the resources with open findings that match sel, in
// its order, at most sel.Limit of them.
func (r *CHRepo) RankResources(ctx context.Context, sel RankSelect) ([]RankedResource, error) {
	if sel.Limit < 1 {
		return nil, fmt.Errorf("RankResources: limit must be positive")
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// The ranking aggregates every open finding: the server kills it at its
	// bound rather than leaving it running after the caller gave up.
	qCtx = r.ch.WithQuerySettings(qCtx, map[string]any{"max_execution_time": 8})
	query, args := rankQuery(sel)
	var out []RankedResource
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				rr              RankedResource
				cnt             uint64
				maxScore        uint8
				hasKEV, mustFix uint8
				unscored        uint64
			)
			if err := rows.Scan(&rr.ResourceID, &cnt, &maxScore, &rr.WorstBand, &hasKEV, &mustFix, &unscored); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			rr.Count, rr.MaxScore, rr.Unscored = int(cnt), maxScore, int(unscored)
			rr.HasKEV, rr.MustFix = hasKEV != 0, mustFix != 0
			out = append(out, rr)
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, fmt.Errorf("RankResources: %w", err)
	}
	return out, nil
}

// TopFinding is a resource's worst open finding and the signals across all of
// its open findings: the "why" of its risk.
type TopFinding struct {
	FindingID     string
	Title         string
	CheckID       string // the CVE for a supply-chain finding
	Score         uint8
	KEV           bool
	MustFixClass  string
	MustFixReason string // compact evidence, e.g. "internet-reachable (2 hops) · KEV · blast 42"
	AnyKEV        bool
	MustFixCount  int
	// Issues counts the distinct issues: findings deduplicated by check id
	// (the CVE), so one CVE reported by two sources counts once. IssueKeys
	// lists them, at most maxIssueKeys; IssuesCapped says the list stopped.
	Issues       int
	IssueKeys    []string
	IssuesCapped bool
}

// maxIssueKeys bounds the issue keys returned per resource, which a group of
// packages unions to count its distinct CVEs.
const maxIssueKeys = 500

// topFindingByResourceForIDs returns, per resource, its worst open finding
// (argMax over score, a KEV breaking ties) and the rollup signals. Scoped to
// the id set on both sides, like riskByResourceForIDs; %s appears twice and
// %d is maxIssueKeys. Inner aliases avoid the column names (error 184).
const topFindingByResourceForIDs = `SELECT resource_id,
		argMax(tuple(legacy.id, f_title, f_check, inner_score, inner_kev, inner_class, inner_reason),
		       tuple(inner_score, inner_kev, legacy.id)) AS top,
		max(inner_kev) AS any_kev,
		countIf(inner_class = 'must_fix') AS must_fix_n,
		uniqExact(if(f_check != '', f_check, legacy.id)) AS issues,
		groupUniqArray(%d)(if(f_check != '', f_check, legacy.id)) AS issue_keys
	FROM (
		SELECT id, resource_id, argMax(title, synced_at) AS f_title, argMax(check_id, synced_at) AS f_check
		FROM findings
		WHERE resource_id IN (%s) AND ` + NotAlertOnlyCond + `
		GROUP BY source, id, resource_id
		HAVING argMax(resolved_at, synced_at) < toDateTime('2000-01-01 00:00:00')
	) legacy
	LEFT JOIN (
		SELECT id,
			argMax(score, enriched_at)           AS inner_score,
			argMax(known_exploited, enriched_at) AS inner_kev,
			argMax(must_fix_class, enriched_at)  AS inner_class,
			argMax(must_fix_reason, enriched_at) AS inner_reason
		FROM finding_enrichment
		WHERE id IN (SELECT id FROM findings WHERE resource_id IN (%s) AND ` + NotAlertOnlyCond + `)
		GROUP BY id
	) fe ON legacy.id = fe.id
	GROUP BY resource_id`

// TopFindingByResource returns the worst open finding of each resource that
// has one. A resource with no open finding is absent.
func (r *CHRepo) TopFindingByResource(ctx context.Context, ids []string) (map[string]TopFinding, error) {
	out := map[string]TopFinding{}
	if len(ids) == 0 {
		return out, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ph, args := dbutil.CHIn(ids)
	query := fmt.Sprintf(topFindingByResourceForIDs, maxIssueKeys, ph, ph)
	args = append(args, args...)
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				id      string
				top     []any
				anyKEV  uint8
				mustFix uint64
				issues  uint64
				keys    []string
			)
			if err := rows.Scan(&id, &top, &anyKEV, &mustFix, &issues, &keys); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			tf, err := decodeTopFinding(top)
			if err != nil {
				return fmt.Errorf("top finding of %s: %w", id, err)
			}
			tf.AnyKEV, tf.MustFixCount = anyKEV != 0, int(mustFix)
			tf.Issues, tf.IssueKeys, tf.IssuesCapped = int(issues), keys, int(issues) > len(keys)
			out[id] = tf
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, fmt.Errorf("TopFindingByResource: %w", err)
	}
	return out, nil
}

// decodeTopFinding reads the argMax tuple: id, title, check id, score, KEV,
// must-fix class and reason.
func decodeTopFinding(t []any) (TopFinding, error) {
	if len(t) != 7 {
		return TopFinding{}, fmt.Errorf("tuple has %d fields, want 7", len(t))
	}
	var tf TopFinding
	var ok [7]bool
	tf.FindingID, ok[0] = t[0].(string)
	tf.Title, ok[1] = t[1].(string)
	tf.CheckID, ok[2] = t[2].(string)
	tf.Score, ok[3] = t[3].(uint8)
	var kev uint8
	kev, ok[4] = t[4].(uint8)
	tf.KEV = kev != 0
	tf.MustFixClass, ok[5] = t[5].(string)
	tf.MustFixReason, ok[6] = t[6].(string)
	for i, good := range ok {
		if !good {
			return TopFinding{}, fmt.Errorf("tuple field %d has type %T", i, t[i])
		}
	}
	return tf, nil
}
