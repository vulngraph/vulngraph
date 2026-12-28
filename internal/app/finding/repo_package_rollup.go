package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const packageRollupTimeout = 20 * time.Second

// openOnPackages is the open findings on a chunk of packages, collapsed with
// argMax (never FINAL) to their current rows. Only the columns the rollup
// counts and sorts on are read; the top findings are hydrated by id afterwards.
// The package list is bound three times, in text order: the candidate ids, the
// current-resource check and the enrichment scope. Candidates are chosen by id and
// then collapsed over ALL their versions: a provider-native id can move between
// resources, and filtering the versions by resource first would hide the newer
// row that moved it, leaving the stale one to claim membership.
// The aggregate aliases carry a cur_ prefix: an alias equal to a column name
// would capture the WHERE predicate on that column.
const openOnPackages = `SELECT f.id AS id, f.cur_severity AS severity, fe.score AS score, fe.score_band AS score_band, fe.known_exploited AS known_exploited, fe.enr_at AS enr_at
	FROM (
		SELECT id, argMax(severity, synced_at) AS cur_severity, argMax(resource_id, synced_at) AS cur_resource,
			argMax(resolved_at, synced_at) AS cur_resolved
		FROM findings
		WHERE id IN (SELECT id FROM findings WHERE resource_id IN (%[1]s) AND ` + NotAlertOnlyCond + `) AND ` + NotAlertOnlyCond + `
		GROUP BY id
		HAVING cur_resource IN (%[1]s) AND cur_resolved < toDateTime('2000-01-01 00:00:00')
	) f
	LEFT JOIN (
		SELECT id, argMax(score, enriched_at) AS score, argMax(score_band, enriched_at) AS score_band, argMax(known_exploited, enriched_at) AS known_exploited,
			max(enriched_at) AS enr_at
		FROM finding_enrichment
		WHERE id IN (SELECT id FROM findings WHERE resource_id IN (%[1]s) AND ` + NotAlertOnlyCond + `)
		GROUP BY id
	) fe ON fe.id = f.id`

const (
	rollupCountsQuery = `SELECT severity, known_exploited, count(), max(score),
		countIf(score_band = '' OR enr_at < toDateTime64(now() - INTERVAL 48 HOUR, 3))
		FROM (` + openOnPackages + `) GROUP BY severity, known_exploited`
	rollupTopQuery = `SELECT id, score, known_exploited FROM (` + openOnPackages + `)
		ORDER BY score DESC, known_exploited DESC, id ASC LIMIT ?`
)

// rollupSelector is the part of the ClickHouse client a rollup reads through.
// *db.CH implements it; a test substitutes one whose second read fails.
type rollupSelector interface {
	Select(ctx context.Context, scan func(driver.Rows) error, query string, args ...any) error
	WithQuerySettings(ctx context.Context, settings map[string]any) context.Context
}

// RollupOpenOnPackages counts the open findings on the packages and picks the
// top best of them. The ids are read in bounded batches, each its own query
// with its own timeout, and any batch failing fails the call: a partial sum
// would read as a smaller estate-wide problem than there is.
func (r *CHRepo) RollupOpenOnPackages(ctx context.Context, packageIDs []string, top int) (RollupCounts, error) {
	return rollupOpenOnPackages(ctx, r.ch, packageIDs, top)
}

func rollupOpenOnPackages(ctx context.Context, sel rollupSelector, packageIDs []string, top int) (RollupCounts, error) {
	if top < 1 || top > MaxRollupTop {
		return RollupCounts{}, fmt.Errorf("RollupOpenOnPackages: invalid read bounds")
	}
	batches, err := dbutil.CHStringBatches(packageIDs)
	if err != nil {
		return RollupCounts{}, fmt.Errorf("RollupOpenOnPackages: %w", err)
	}
	out := RollupCounts{BySeverity: map[Severity]int{}}
	for _, batch := range batches {
		chunk, err := rollupBatch(ctx, sel, batch, top, out)
		if err != nil {
			return RollupCounts{}, fmt.Errorf("RollupOpenOnPackages: %w", err)
		}
		out.merge(chunk, top)
	}
	return out, nil
}

// rollupBatch reads one batch's counts and, only when the batch can change the
// top list, its best findings. so is what the earlier batches already hold: a
// batch whose highest score is below the current top's lowest cannot enter it.
func rollupBatch(ctx context.Context, sel rollupSelector, ids []string, top int, so RollupCounts) (RollupCounts, error) {
	ctx, cancel := context.WithTimeout(ctx, packageRollupTimeout)
	defer cancel()
	ctx = sel.WithQuerySettings(ctx, map[string]any{
		"max_execution_time": int(packageRollupTimeout / time.Second), "max_memory_usage": 512 << 20,
		"max_bytes_before_external_group_by": 128 << 20,
	})
	placeholders, idArgs := dbutil.CHIn(ids)
	args := append(append(append([]any{}, idArgs...), idArgs...), idArgs...)

	chunk := RollupCounts{BySeverity: map[Severity]int{}}
	err := sel.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				severity string
				kev      uint8
				n, unsc  uint64
				maxScore uint8
			)
			if err := rows.Scan(&severity, &kev, &n, &maxScore, &unsc); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			chunk.Total += int(n)
			chunk.BySeverity[Severity(severity)] += int(n)
			chunk.Unscored += int(unsc)
			chunk.MaxScore = max(chunk.MaxScore, maxScore)
			if kev != 0 {
				chunk.KEV += int(n)
			}
		}
		return rows.Err()
	}, fmt.Sprintf(rollupCountsQuery, placeholders), args...)
	if err != nil {
		return RollupCounts{}, fmt.Errorf("counts: %w", err)
	}
	if chunk.Total == 0 || (len(so.TopRefs) >= top && chunk.MaxScore < so.TopRefs[top-1].Score) {
		return chunk, nil
	}

	err = sel.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				ref RollupRef
				kev uint8
			)
			if err := rows.Scan(&ref.ID, &ref.Score, &kev); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			ref.KnownExploited = kev != 0
			chunk.TopRefs = append(chunk.TopRefs, ref)
		}
		return rows.Err()
	}, fmt.Sprintf(rollupTopQuery, placeholders), append(args, top)...)
	if err != nil {
		return RollupCounts{}, fmt.Errorf("top: %w", err)
	}
	return chunk, nil
}
