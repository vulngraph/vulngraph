package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// IaCAttributionRules are the correlator rules whose defined_in edges count as
// IaC attribution: a resource a Terraform state or a Kubernetes manifest in a
// repo declares. The image and identity-text rules also draw defined_in edges,
// but they name a repo that mentions or builds something, not one that deploys
// the resource.
var IaCAttributionRules = []string{"tf_ownership", "k8s_manifest_ownership"}

const accountIaCTimeout = 30 * time.Second

// accountIaCGroups counts one account's live resources by the repo and declaring
// path of their strongest IaC defined_in edge (highest confidence, ties on the
// repo id). groupArray keeps a few example resource ids per group.
var accountIaCGroups = `
SELECT repo, repo_path, uniqExact(id) AS resources, groupArray(5)(id) AS samples
FROM (
    SELECT src_id AS id,
           argMin(dst_id, (conf_rank, dst_id))    AS repo,
           argMin(edge_path, (conf_rank, dst_id)) AS repo_path
    FROM (
        SELECT src_id, dst_id,
               JSONExtractString(argMax(properties, synced_at), 'path') AS edge_path,
               multiIf(JSONExtractString(argMax(properties, synced_at), 'confidence') = 'high', 0,
                       JSONExtractString(argMax(properties, synced_at), 'confidence') = 'medium', 1,
                       JSONExtractString(argMax(properties, synced_at), 'confidence') = 'low', 2, 3) AS conf_rank
        FROM graph_edges
        WHERE edge_type = 'defined_in' AND ` + graphschema.EdgeFreshnessCond + `
          AND src_id IN (SELECT id FROM assets WHERE account_id = ? AND ` + inventoryReadCond + ` GROUP BY id)
        GROUP BY src_id, dst_id
        HAVING JSONExtractString(argMax(properties, synced_at), 'rule') IN (` + quotedCSV(IaCAttributionRules) + `)
    )
    GROUP BY src_id
)
GROUP BY repo, repo_path
ORDER BY resources DESC, repo, repo_path
LIMIT ?
`

// accountNewestSeen is the most recent observation of any live resource in an
// account: a connector that stopped sweeping leaves it old.
var accountNewestSeen = `SELECT max(last_seen) FROM assets WHERE account_id = ? AND ` + inventoryReadCond

// attributedAccounts lists, in account order after a cursor, the accounts with
// at least a minimum number of live resources an IaC rule attributes to a repo.
var attributedAccounts = `
SELECT account_id, uniqExact(id) AS resources
FROM assets
WHERE account_id > ? AND ` + inventoryReadCond + `
  AND id IN (
    SELECT src_id FROM graph_edges
    WHERE edge_type = 'defined_in' AND ` + graphschema.EdgeFreshnessCond + `
    GROUP BY src_id, dst_id
    HAVING JSONExtractString(argMax(properties, synced_at), 'rule') IN (` + quotedCSV(IaCAttributionRules) + `)
  )
GROUP BY account_id
HAVING resources >= ?
ORDER BY account_id
LIMIT ?
`

// IaCGroup is how many live resources of an account one repo and declaring path
// attribute to themselves, with a few example resource ids.
type IaCGroup struct {
	Repo      string
	Path      string
	Resources int
	Samples   []string
}

// AccountIaCGroups returns up to limit groups of an account, largest first.
func (r *CHRepo) AccountIaCGroups(ctx context.Context, account string, limit int) ([]IaCGroup, error) {
	ctx, cancel := context.WithTimeout(ctx, accountIaCTimeout)
	defer cancel()
	var out []IaCGroup
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				g IaCGroup
				n uint64
			)
			if err := rows.Scan(&g.Repo, &g.Path, &n, &g.Samples); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			g.Resources = int(n)
			out = append(out, g)
		}
		return rows.Err()
	}, accountIaCGroups, account, limit)
	if err != nil {
		return nil, fmt.Errorf("AccountIaCGroups: %w", err)
	}
	return out, nil
}

// AccountNewestSeen returns the newest last_seen among an account's live
// resources; the zero time when it has none.
func (r *CHRepo) AccountNewestSeen(ctx context.Context, account string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, accountIaCTimeout)
	defer cancel()
	var newest time.Time
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&newest); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, accountNewestSeen, account)
	if err != nil {
		return time.Time{}, fmt.Errorf("AccountNewestSeen: %w", err)
	}
	if newest.Year() < 2000 { // max() over no rows is the epoch
		return time.Time{}, nil
	}
	return newest, nil
}

// AttributedAccounts returns up to limit account ids greater than after, in
// order, that have at least minResources IaC-attributed live resources.
func (r *CHRepo) AttributedAccounts(ctx context.Context, after string, minResources, limit int) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, accountIaCTimeout)
	defer cancel()
	var out []string
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				account string
				n       uint64
			)
			if err := rows.Scan(&account, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out = append(out, account)
		}
		return rows.Err()
	}, attributedAccounts, after, minResources, limit)
	if err != nil {
		return nil, fmt.Errorf("AttributedAccounts: %w", err)
	}
	return out, nil
}
