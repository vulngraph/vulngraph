package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// IaCAttributionRules are the correlator rules whose defined_in edges count as
// IaC attribution: a resource a Terraform state or a Kubernetes manifest in a
// repo declares. The image and identity-text rules also draw defined_in edges,
// but they name a repo that mentions or builds something, not one that deploys
// the resource. A rule's low-confidence edges are left out as well.
var IaCAttributionRules = []string{"tf_ownership", "k8s_manifest_ownership"}

// Bounds of the rollup and its reads.
const (
	// RollupMaxAge is how old an account's rollup may be and still be read; an
	// older one is as good as none.
	RollupMaxAge = 3 * time.Hour
	// MaxRollupRepos is how many repos per account the rollup keeps; the rest are
	// summarised by a row with an empty repo and the account reads as truncated.
	MaxRollupRepos = 200
	// MaxRollupPaths is how many declaring paths per repo the rollup keeps apart.
	MaxRollupPaths = 20
	// rollupMaxGroups bounds the (account, repo, path) groups one aggregation may
	// return. More means the estate outgrew the rollup, and the run fails.
	rollupMaxGroups = 500000
	rollupSamples   = 5
)

// Per-query settings. The aggregation runs once an hour on one worker: its group
// state holds only ids and short strings, and it spills to disk above 1 GiB, with
// a 2 GiB ceiling that leaves the server's other queries their memory. The reads
// touch at most 50 accounts of at most 4,200 rows each.
var (
	rollupAggregateSettings = map[string]any{
		"max_memory_usage":                   int64(2 << 30),
		"max_bytes_before_external_group_by": int64(1 << 30),
		"max_bytes_in_join":                  int64(1 << 30),
		"join_algorithm":                     "auto",
		"max_execution_time":                 900,
	}
	rollupReadSettings = map[string]any{"max_memory_usage": int64(256 << 20), "max_execution_time": 30}
)

const (
	rollupAggregateTimeout = 20 * time.Minute
	rollupWriteTimeout     = 5 * time.Minute
	rollupReadTimeout      = 30 * time.Second
)

// estateIaCGroups counts, for every account, the live resources by the repo and
// declaring path of their strongest IaC defined_in edge (highest confidence,
// ties on the repo id, low confidence excluded). Group state is the rule, the
// confidence and the path of each edge, never its whole properties JSON. The
// account comes from the resource's newest asset row, joined by id.
var estateIaCGroups = `
SELECT acct, repo, repo_path, count() AS resources, groupArray(5)(id) AS samples, max(seen) AS newest_seen
FROM (
    SELECT src_id AS id,
           argMin(dst_id, (conf_rank, dst_id))    AS repo,
           argMin(edge_path, (conf_rank, dst_id)) AS repo_path
    FROM (
        SELECT src_id, dst_id,
               argMax(JSONExtractString(properties, 'rule'), synced_at)       AS rule,
               argMax(JSONExtractString(properties, 'confidence'), synced_at) AS conf,
               argMax(JSONExtractString(properties, 'path'), synced_at)       AS edge_path,
               multiIf(conf = 'high', 0, conf = 'medium', 1, 2)               AS conf_rank
        FROM graph_edges
        WHERE edge_type = 'defined_in' AND ` + graphschema.EdgeFreshnessCond + `
        GROUP BY src_id, dst_id
        HAVING rule IN (` + quotedCSV(IaCAttributionRules) + `) AND conf != 'low' AND dst_id != ''
    )
    GROUP BY src_id
) AS strongest
INNER JOIN (
    SELECT id AS asset_id, argMax(account_id, synced_at) AS acct, max(last_seen) AS seen
    FROM assets
    WHERE ` + inventoryReadCond + `
      AND id IN (SELECT src_id FROM graph_edges WHERE edge_type = 'defined_in' AND ` + graphschema.EdgeFreshnessCond + `)
    GROUP BY id
    HAVING acct != ''
) AS owners ON strongest.id = owners.asset_id
GROUP BY acct, repo, repo_path
ORDER BY resources DESC, acct, repo, repo_path
LIMIT ?
`

const insertAccountIaCRollup = `INSERT INTO account_iac_rollup (account_id, repo, repo_path, resources, samples, newest_seen, computed_at)`

// accountIaCRollupRead returns each key's newest row for the accounts; the sorting
// key starts with account_id, so the IN prunes on the primary key.
const accountIaCRollupRead = `
SELECT account_id, repo, repo_path,
       argMax(resources, computed_at), argMax(samples, computed_at), argMax(newest_seen, computed_at), max(computed_at)
FROM account_iac_rollup
WHERE account_id IN (%s)
GROUP BY account_id, repo, repo_path
LIMIT ?
`

// attributedAccounts lists, in account order after a cursor, the accounts whose
// current rollup holds at least a minimum number of resources.
var attributedAccounts = fmt.Sprintf(`
SELECT account_id, sum(n) AS resources
FROM (
    SELECT account_id, repo, repo_path, argMax(resources, computed_at) AS n, max(computed_at) AS at
    FROM account_iac_rollup
    WHERE account_id > ? AND repo != ''
    GROUP BY account_id, repo, repo_path
    HAVING at > now() - INTERVAL %d SECOND
)
GROUP BY account_id
HAVING resources >= ?
ORDER BY account_id
LIMIT ?
`, int(RollupMaxAge.Seconds()))

// RollupRow is one row of account_iac_rollup. See migration 00011.
type RollupRow struct {
	Account    string
	Repo       string
	Path       string
	Resources  int
	Samples    []string
	NewestSeen time.Time
	ComputedAt time.Time
}

// EstateIaCGroups runs the aggregation over every account: up to limit groups,
// largest first. ComputedAt is left zero.
func (r *CHRepo) EstateIaCGroups(ctx context.Context, limit int) ([]RollupRow, error) {
	ctx, cancel := context.WithTimeout(r.ch.WithQuerySettings(ctx, rollupAggregateSettings), rollupAggregateTimeout)
	defer cancel()
	var out []RollupRow
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				g RollupRow
				n uint64
			)
			if err := rows.Scan(&g.Account, &g.Repo, &g.Path, &n, &g.Samples, &g.NewestSeen); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			g.Resources = int(n)
			out = append(out, g)
		}
		return rows.Err()
	}, estateIaCGroups, limit)
	if err != nil {
		return nil, fmt.Errorf("EstateIaCGroups: %w", err)
	}
	return out, nil
}

// WriteAccountIaCRollup stores rows; every row names its own ComputedAt.
func (r *CHRepo) WriteAccountIaCRollup(ctx context.Context, rows []RollupRow) error {
	ctx, cancel := context.WithTimeout(ctx, rollupWriteTimeout)
	defer cancel()
	err := r.ch.Batch(ctx, insertAccountIaCRollup, func(b driver.Batch) error {
		for _, row := range rows {
			samples := row.Samples
			if samples == nil {
				samples = []string{}
			}
			if err := b.Append(row.Account, row.Repo, row.Path, uint64(row.Resources), samples, row.NewestSeen, row.ComputedAt); err != nil {
				return fmt.Errorf("append: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("WriteAccountIaCRollup: %w", err)
	}
	return nil
}

// AccountIaCRollup reads the newest row of every key of the accounts.
func (r *CHRepo) AccountIaCRollup(ctx context.Context, accounts []string) ([]RollupRow, error) {
	if len(accounts) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(r.ch.WithQuerySettings(ctx, rollupReadSettings), rollupReadTimeout)
	defer cancel()
	keys, args := dbutil.CHIn(accounts)
	args = append(args, len(accounts)*MaxRollupRepos*(MaxRollupPaths+1)+len(accounts))
	var out []RollupRow
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				g RollupRow
				n uint64
			)
			if err := rows.Scan(&g.Account, &g.Repo, &g.Path, &n, &g.Samples, &g.NewestSeen, &g.ComputedAt); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			g.Resources = int(n)
			out = append(out, g)
		}
		return rows.Err()
	}, fmt.Sprintf(accountIaCRollupRead, keys), args...)
	if err != nil {
		return nil, fmt.Errorf("AccountIaCRollup: %w", err)
	}
	return out, nil
}

// AttributedAccounts returns up to limit account ids greater than after, in
// order, whose current rollup holds at least minResources resources.
func (r *CHRepo) AttributedAccounts(ctx context.Context, after string, minResources, limit int) ([]string, error) {
	ctx, cancel := context.WithTimeout(r.ch.WithQuerySettings(ctx, rollupReadSettings), rollupReadTimeout)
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
