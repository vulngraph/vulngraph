package finding

import (
	"context"
	"fmt"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// Candidate IDs use the source sort key, but the outer read still considers
// every source for an ID. A newer provider observation must not resurrect an
// old CSPM row as a resolution candidate. The resource prefilter matches
// ByResourceIDs; repeated reads share the client's storage snapshot.
const resolutionCandidatesByResources = `SELECT id,
 argMax(source,synced_at) AS current_source,
 argMax(type,synced_at),argMax(resource_id,synced_at),argMax(check_id,synced_at),
 argMax(resolved_at,synced_at) AS current_resolved
 FROM findings
 WHERE id IN (SELECT id FROM findings WHERE source IN ('cspm','iac_terraform') AND resource_id IN (%s))
 GROUP BY id
 HAVING argMax(resource_id,synced_at) IN (%s) AND current_source IN ('cspm','iac_terraform') AND toYear(current_resolved)<=2000
 LIMIT %d`

func (r *CHRepo) ResolutionCandidatesByResourceIDs(ctx context.Context, ids []string) ([]ResolutionCandidate, error) {
	batches, err := dbutil.CHStringBatches(ids)
	if err != nil {
		return nil, fmt.Errorf("ResolutionCandidatesByResourceIDs: %w", err)
	}
	var out []ResolutionCandidate
	for _, batch := range batches {
		rows, err := r.resolutionCandidatesBatch(ctx, batch)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(out) > byResourceIDsMaxRows {
			return nil, fmt.Errorf("ResolutionCandidatesByResourceIDs: %w", ErrResultTooLarge)
		}
	}
	return out, nil
}

func (r *CHRepo) resolutionCandidatesBatch(ctx context.Context, ids []string) ([]ResolutionCandidate, error) {
	qCtx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	keys, args := dbutil.CHIn(ids)
	args = append(args, args...)
	query := fmt.Sprintf(resolutionCandidatesByResources, keys, keys, byResourceIDsMaxRows+1)
	var out []ResolutionCandidate
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var c ResolutionCandidate
			if err := rows.Scan(&c.ID, &c.Source, &c.Type, &c.ResourceID, &c.CheckID, &c.ResolvedAt); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out = append(out, c)
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, fmt.Errorf("ResolutionCandidatesByResourceIDs: %w", err)
	}
	return out, nil
}
