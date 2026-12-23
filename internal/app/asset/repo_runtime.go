package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// runtimeAssetIDs selects the ids of the container runtimes the workload
// inventory is judged on. The subquery's `type IN (...)` prunes on the table's
// (type, id) sort key and admits an id if ANY stored version had a runtime type;
// the outer read keeps ALL of an admitted id's versions, because a `type IN`
// filter on the aggregation itself would drop a newer non-runtime version and
// leave the old one looking current. The HAVING then judges the CURRENT version
// (argMax by synced_at): its type must be a runtime, and a Lambda function must
// not be a zip archive (package_type Zip), so an image-packaged or unclassified
// one is kept. The field is extracted inside argMax so the aggregation state is
// one short string per id, not the whole metadata blob. One extra row proves
// truncation.
var runtimeAssetIDs = `SELECT id FROM assets
	WHERE id IN (SELECT id FROM assets WHERE type IN (` + quotedCSV(append(append([]string{}, runtimeTypes...), lambdaType)) + `))
	GROUP BY id
	HAVING argMax(type, synced_at) IN (` + quotedCSV(runtimeTypes) + `)
	   OR (argMax(type, synced_at) = '` + lambdaType + `'
	       AND argMax(JSONExtractString(metadata, 'package_type'), synced_at) != 'Zip')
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

// runtimeHighWaters is the newest last_seen of every runtime scope: one row per
// (current type, connector, account, region). Every Lambda function counts, zip
// or not, because the scope's liveness is the connector's, not the function's
// package type. The connector id is extracted inside argMax, as above.
var runtimeHighWaters = `SELECT t, conn, acct, reg, max(ls) FROM (
	SELECT argMax(type, synced_at) AS t,
	       argMax(JSONExtractString(metadata, 'prov_connector_id'), synced_at) AS conn,
	       argMax(account_id, synced_at) AS acct,
	       argMax(region, synced_at) AS reg,
	       max(last_seen) AS ls
	FROM assets
	WHERE id IN (SELECT id FROM assets WHERE type IN (` + quotedCSV(append(append([]string{}, runtimeTypes...), lambdaType)) + `))
	GROUP BY id
	HAVING t IN (` + quotedCSV(append(append([]string{}, runtimeTypes...), lambdaType)) + `)
) GROUP BY t, conn, acct, reg`

// RuntimeHighWaters returns each runtime scope's newest sighting.
func (r *CHRepo) RuntimeHighWaters(ctx context.Context) (map[RuntimeScope]time.Time, error) {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	out := map[RuntimeScope]time.Time{}
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var sc RuntimeScope
			var at time.Time
			if err := rows.Scan(&sc.Type, &sc.ConnectorID, &sc.AccountID, &sc.Region, &at); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out[sc] = at
		}
		return rows.Err()
	}, runtimeHighWaters)
	if err != nil {
		return nil, fmt.Errorf("RuntimeHighWaters: %w", err)
	}
	return out, nil
}
