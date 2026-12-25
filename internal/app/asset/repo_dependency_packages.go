package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// dependencyPackageIDs: the packages a repository's SBOM lists, by its fresh
// depends_on edges. src_id leads graph_edges' sort key.
const dependencyPackageIDs = `SELECT DISTINCT dst_id FROM graph_edges
 WHERE src_id = ? AND edge_type = 'depends_on' AND dst_type = 'package' AND ` + graphschema.EdgeFreshnessCond + `
 ORDER BY dst_id LIMIT ?`

// DependencyPackageIDs returns up to limit of the packages repoID's SBOM lists.
func (r *CHRepo) DependencyPackageIDs(ctx context.Context, repoID string, limit int) ([]string, error) {
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var ids []string
	err := r.ch.Select(qctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan dependency package: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, dependencyPackageIDs, repoID, limit)
	if err != nil {
		return nil, fmt.Errorf("DependencyPackageIDs: %w", err)
	}
	return ids, nil
}
