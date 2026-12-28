package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

const sweepCandidatesQ = `WITH page AS (
 SELECT id FROM findings WHERE source=? AND id>? AND id<=?
 GROUP BY source,id ORDER BY source,id LIMIT ?)` + sweepCandidateRowsQ

const sweepColdCandidatesQ = `WITH page AS (
 SELECT id FROM findings WHERE source=? AND id>? AND id<=? AND severity=?
 GROUP BY source,id ORDER BY source,id LIMIT ?)` + sweepCandidateRowsQ

const sweepCandidateRowsQ = `
 SELECT f.id,argMax(f.severity,f.synced_at),argMax(f.resolved_at,f.synced_at),
 coalesce(fe.enr_at,toDateTime64(0,3)) FROM findings f
 LEFT JOIN (SELECT id,if(argMax(score_band,enriched_at)='',toDateTime64(0,3),max(enriched_at)) AS enr_at FROM finding_enrichment
 WHERE id IN (SELECT id FROM page) GROUP BY id) fe ON fe.id=f.id
 WHERE f.source=? AND f.id IN (SELECT id FROM page)
 GROUP BY f.id,fe.enr_at ORDER BY f.id`

// This is only a conservative existence probe, not a current finding read.
// A latest matching finding must have a physical matching row. Old versions
// may keep the answer true and cause extra paging; they cannot hide a match.
const sweepSeverityPresenceQ = `SELECT toUInt8(1) FROM findings
 WHERE source=? AND id>'' AND id<=? AND severity=? LIMIT 1`

// SweepCandidates skips a cold severity pass only when no physical row matches.
// A cold page discovers keys from physical severity matches, then validates
// their latest state without that predicate. Old versions can add work but
// cannot establish eligibility. Other passes retain the original key query.
// It selects immutable keys first and retains every selected row,
// including resolved or already-current findings. During paging, eligibility
// never determines the seek key or EOF. Repeated findings references share a snapshot.
// A wide-key page returns a byte-bounded prefix and leaves the rest for the
// next seek. The driver still drains this query so clipping is not cancellation.
func (r *CHRepo) SweepCandidates(ctx context.Context, scope SweepRange, after string, limit int, filter Filter) (SweepKeyPage, []string, error) {
	if limit < 1 || limit > 8192 {
		return SweepKeyPage{}, nil, fmt.Errorf("SweepCandidates: limit must be 1..8192")
	}
	if !filter.Unenriched && filter.EnrichedBefore.IsZero() {
		return SweepKeyPage{}, nil, fmt.Errorf("SweepCandidates: missing pass cutoff")
	}
	filter.EnrichedBefore = filter.EnrichedBefore.Truncate(time.Millisecond)
	ctx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	ctx = r.ch.WithQuerySettings(ctx, map[string]any{"enable_shared_storage_snapshot_in_query": 1, "optimize_aggregation_in_order": 1, "aggregation_in_order_max_block_bytes": 4 << 20, "max_block_size": 4096})
	if filter.Unenriched && after == "" {
		possible, err := r.sweepSeverityPresent(ctx, scope, filter.Severity)
		if err != nil {
			return SweepKeyPage{}, nil, fmt.Errorf("SweepCandidates: severity presence: %w", err)
		}
		if !possible {
			// The source/range has no physical match in this query's snapshot.
			// Later changes belong to a subsequent pass, as for changes behind
			// an already advanced cursor. This is not scoring completion.
			return SweepKeyPage{Done: true}, nil, nil
		}
	}
	query := sweepCandidatesQ
	args := []any{scope.Source, after, scope.ThroughID, limit, scope.Source}
	if filter.Unenriched {
		query = sweepColdCandidatesQ
		args = []any{scope.Source, after, scope.ThroughID, string(filter.Severity), limit, scope.Source}
	}
	var page SweepKeyPage
	var eligible []string
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	bytes := 0
	readRows := 0
	clipped := false
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			var severity string
			var resolved, enriched time.Time
			if err := rows.Scan(&id, &severity, &resolved, &enriched); err != nil {
				return err
			}
			readRows++
			if readRows > limit {
				return fmt.Errorf("candidate query exceeds row limit")
			}
			if clipped {
				continue
			}
			if len(id) > 1<<20 {
				return fmt.Errorf("candidate ID exceeds byte limit")
			}
			if bytes+len(id) > 1<<20 {
				clipped = true
				continue
			}
			bytes += len(id)
			page.IDs = append(page.IDs, id)
			page.AfterID = id
			wanted := !enriched.Before(epoch) && !enriched.After(filter.EnrichedBefore)
			if filter.Unenriched {
				wanted = enriched.Before(epoch) && severity == string(filter.Severity)
			}
			if resolved.Before(epoch) && wanted {
				eligible = append(eligible, id)
			}
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return SweepKeyPage{}, nil, fmt.Errorf("SweepCandidates: %w", err)
	}
	page.Done = !clipped && readRows < limit
	return page, eligible, err
}

func (r *CHRepo) sweepSeverityPresent(ctx context.Context, scope SweepRange, severity Severity) (bool, error) {
	var found bool
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var present uint8
			if err := rows.Scan(&present); err != nil {
				return err
			}
			found = present != 0
		}
		return rows.Err()
	}, sweepSeverityPresenceQ, scope.Source, scope.ThroughID, string(severity))
	return found, err
}
