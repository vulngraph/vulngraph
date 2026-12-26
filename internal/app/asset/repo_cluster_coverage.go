package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// clusterCoverageTypes are the asset types the cluster coverage rule joins:
// the managed clusters and the k8s_cluster a Kubernetes connector writes.
var clusterCoverageTypes = append(append([]string{}, managedClusterTypes...), k8sType)

// clusterCoverageIDs selects the ids of the clusters coverage is derived from.
// As runtimeAssetIDs: the subquery's `type IN (...)` prunes on the (type, id)
// sort key and admits an id any stored version of which had one of the types,
// and the HAVING judges the current version (argMax by synced_at). The rows
// feed the UI, so inventoryReadCond gates them. One extra row proves
// truncation.
var clusterCoverageIDs = `SELECT id FROM assets
	WHERE id IN (SELECT id FROM assets WHERE type IN (` + quotedCSV(clusterCoverageTypes) + `))
	  AND ` + inventoryReadCond + `
	GROUP BY id
	HAVING argMax(type, synced_at) IN (` + quotedCSV(clusterCoverageTypes) + `)
	ORDER BY id LIMIT ?`

// ListClusterCoverageAssets returns the managed and Kubernetes cluster assets
// the coverage rule reads, and whether more exist than limit.
func (r *CHRepo) ListClusterCoverageAssets(ctx context.Context, limit int) ([]Asset, bool, error) {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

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
	}, clusterCoverageIDs, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("ListClusterCoverageAssets: ids: %w", err)
	}
	truncated := len(ids) > limit
	ids = ids[:min(len(ids), limit)]
	assets, err := r.byIDsCtx(qCtx, ids)
	if err != nil {
		return nil, false, fmt.Errorf("ListClusterCoverageAssets: %w", err)
	}
	return assets, truncated, nil
}
