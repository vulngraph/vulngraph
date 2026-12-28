package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const (
	sweepSourceRanges = `SELECT source, max(id) FROM findings WHERE ` + NotAlertOnlyCond + ` GROUP BY source ORDER BY source LIMIT 129`
	sweepSourceKeys   = `SELECT id FROM findings WHERE source = ? AND id > ? AND id <= ?
		GROUP BY source, id ORDER BY source, id LIMIT ?`
	sweepHydrateSuffix = ` WHERE f.source = ? AND f.id IN (%s) GROUP BY ` + findingEnrichmentGroupBy
	sweepEligibleKeys  = `SELECT f.id,
		argMax(f.severity,f.synced_at) AS current_severity,
		argMax(f.resolved_at,f.synced_at) AS current_resolved,
		coalesce(fe.enr_at,toDateTime64(0,3)) AS current_enriched
		FROM findings f LEFT JOIN
		(SELECT id,if(argMax(score_band,enriched_at)='',toDateTime64(0,3),max(enriched_at)) AS enr_at FROM finding_enrichment WHERE id IN (%s) GROUP BY id) fe ON fe.id=f.id
		WHERE f.source=? AND f.id IN (%s) GROUP BY f.id,fe.enr_at
		HAVING current_resolved < toDateTime('2000-01-01') AND %s`
)

// SweepRanges captures a finite primary-key upper bound for each source. It is
// an enumeration boundary, not a transaction snapshot or a scoring watermark.
func (r *CHRepo) SweepRanges(ctx context.Context) ([]SweepRange, error) {
	ctx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	ctx = r.ch.WithQuerySettings(ctx, map[string]any{"optimize_aggregation_in_order": 1, "aggregation_in_order_max_block_bytes": 4 << 20, "max_block_size": 4096})
	var out []SweepRange
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var row SweepRange
			if err := rows.Scan(&row.Source, &row.ThroughID); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	}, sweepSourceRanges)
	if err != nil {
		return nil, fmt.Errorf("SweepRanges: %w", err)
	}
	if len(out) > 128 {
		return nil, fmt.Errorf("SweepRanges: more than 128 finding sources")
	}
	return out, nil
}

// EligibleSweepKeys filters an already bounded immutable-key page. Its result
// count is never a page-completion signal; SweepKeys owns enumeration progress.
func (r *CHRepo) EligibleSweepKeys(ctx context.Context, source string, ids []string, filter Filter) ([]string, error) {
	if len(ids) > 1024 {
		return nil, fmt.Errorf("EligibleSweepKeys: at most 1024 IDs")
	}
	if len(ids) == 0 {
		return nil, nil
	}
	batches, err := dbutil.CHStringBatches(ids)
	if err != nil {
		return nil, fmt.Errorf("EligibleSweepKeys: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	var out []string
	for _, batch := range batches {
		placeholders, idArgs := dbutil.CHIn(batch)
		args := append([]any{}, idArgs...)
		args = append(args, source)
		args = append(args, idArgs...)
		predicate := "current_enriched >= toDateTime('2000-01-01') AND current_enriched <= fromUnixTimestamp64Milli(toInt64(?))"
		if filter.Unenriched {
			predicate = "current_enriched < toDateTime('2000-01-01') AND current_severity = ?"
			args = append(args, string(filter.Severity))
		} else {
			if filter.EnrichedBefore.IsZero() {
				return nil, fmt.Errorf("EligibleSweepKeys: missing pass cutoff")
			}
			args = append(args, filter.EnrichedBefore.UnixMilli())
		}
		query := fmt.Sprintf(sweepEligibleKeys, placeholders, placeholders, predicate)
		err := r.ch.Select(ctx, func(rows driver.Rows) error {
			for rows.Next() {
				var id, severity string
				var resolved, enriched time.Time
				if err := rows.Scan(&id, &severity, &resolved, &enriched); err != nil {
					return err
				}
				out = append(out, id)
			}
			return rows.Err()
		}, query, args...)
		if err != nil {
			return nil, fmt.Errorf("EligibleSweepKeys: %w", err)
		}
	}
	return out, nil
}

// SweepKeys reads only immutable primary keys. Lifecycle/severity predicates
// must be evaluated after this bounded selection: HAVING on the corpus disables
// early LIMIT termination even with ordered aggregation. The cursor always
// comes from these raw keys, including deleted/resolved/nonmatching rows.
func (r *CHRepo) SweepKeys(ctx context.Context, scope SweepRange, after string, limit int) (SweepKeyPage, error) {
	if limit < 1 || limit > 1024 {
		return SweepKeyPage{}, fmt.Errorf("SweepKeys: limit must be 1..1024")
	}
	ctx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	ctx = r.ch.WithQuerySettings(ctx, map[string]any{"optimize_aggregation_in_order": 1, "aggregation_in_order_max_block_bytes": 4 << 20, "max_block_size": 4096})
	var page SweepKeyPage
	bytes := 0
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			bytes += len(id)
			if bytes > 1<<20 {
				return fmt.Errorf("finding key page exceeds 1 MiB of identifiers")
			}
			page.IDs = append(page.IDs, id)
			page.AfterID = id
		}
		return rows.Err()
	}, sweepSourceKeys, scope.Source, after, scope.ThroughID, limit)
	if err != nil {
		return SweepKeyPage{}, fmt.Errorf("SweepKeys: %w", err)
	}
	page.Done = len(page.IDs) < limit
	return page, nil
}

// BySourceIDs is the ordinary latest-state/enrichment reader with an explicit
// immutable leading-key predicate. It avoids probing every producer's parts
// for background batches whose captured source is already known.
func (r *CHRepo) BySourceIDs(ctx context.Context, source string, ids []string) ([]Finding, error) {
	if len(ids) > 1024 {
		return nil, fmt.Errorf("BySourceIDs: at most 1024 identifiers")
	}
	batches, err := dbutil.CHStringBatches(ids)
	if err != nil {
		return nil, fmt.Errorf("BySourceIDs: %w", err)
	}
	var out []Finding
	for _, batch := range batches {
		rows, err := r.bySourceIDsBatch(ctx, source, batch)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

func (r *CHRepo) bySourceIDsBatch(ctx context.Context, source string, ids []string) ([]Finding, error) {
	ctx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	placeholders, idArgs := dbutil.CHIn(ids)
	args := append([]any{}, idArgs...)
	args = append(args, source)
	args = append(args, idArgs...)
	query := fmt.Sprintf(selectFindingsArgMax, "id IN ("+placeholders+")") + fmt.Sprintf(sweepHydrateSuffix, placeholders)
	var out []Finding
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			row, err := scanFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, fmt.Errorf("BySourceIDs: %w", err)
	}
	return out, nil
}
