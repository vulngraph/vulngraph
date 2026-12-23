package asset

import (
	"context"
	"fmt"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// packagesOfRunner reads one runner's packages by its src_id, the lead of the
// sort key. DISTINCT LIMIT stops while streaming; the extra row proves truncation.
const packagesOfRunner = `SELECT DISTINCT dst_id FROM graph_edges
	WHERE src_id = ? AND edge_type = 'runs_package' AND dst_type = 'package' AND ` + graphschema.EdgeFreshnessCond + ` LIMIT ?`

// PackagesOfRunner returns up to limit packages with a fresh runs_package edge
// from the runner; truncated is true when more exist.
func (r *CHRepo) PackagesOfRunner(ctx context.Context, runnerID string, limit int) ([]string, bool, error) {
	if limit < 1 || limit > MaxPackagesRead {
		return nil, false, fmt.Errorf("PackagesOfRunner: invalid read bounds")
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	var ids []string
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, packagesOfRunner, runnerID, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("PackagesOfRunner: %w", err)
	}
	return ids[:min(len(ids), limit)], len(ids) > limit, nil
}
