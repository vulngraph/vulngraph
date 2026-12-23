package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// runtimeAssetIDs selects the ids of the container runtimes the workload
// inventory is judged on. `type IN (...)` prunes on the table's (type, id) sort
// key before the aggregation; the argMax(type) HAVING then keeps only ids whose
// CURRENT type is a runtime, and an image-packaged or unclassified Lambda
// function (package_type is Zip when the code is a zip archive). One extra row
// proves truncation.
var runtimeAssetIDs = `SELECT id FROM assets
	WHERE type IN (` + quotedCSV(append(append([]string{}, runtimeTypes...), lambdaType)) + `)
	GROUP BY id
	HAVING argMax(type, synced_at) IN (` + quotedCSV(runtimeTypes) + `)
	   OR (argMax(type, synced_at) = '` + lambdaType + `'
	       AND JSONExtractString(argMax(metadata, synced_at), 'package_type') != 'Zip')
	ORDER BY max(last_seen) DESC LIMIT ?`

// ListRuntimeAssets returns the runtime assets WorkloadInventory judges, and
// whether more exist than limit.
func (r *CHRepo) ListRuntimeAssets(ctx context.Context, limit int) ([]Asset, bool, error) {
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
	}, runtimeAssetIDs, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("ListRuntimeAssets: ids: %w", err)
	}
	truncated := len(ids) > limit
	ids = ids[:min(len(ids), limit)]
	assets, err := r.byIDsCtx(qCtx, ids)
	if err != nil {
		return nil, false, fmt.Errorf("ListRuntimeAssets: %w", err)
	}
	return assets, truncated, nil
}
