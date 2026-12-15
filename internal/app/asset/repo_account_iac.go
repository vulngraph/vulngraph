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

// RollupRunMarker is the repo of the row that closes an account's run: it is
// written after the account's data rows and its resources is how many data rows
// the run wrote, so a reader can tell a complete run from a partial one.
const RollupRunMarker = "__run__"

// Per-query settings. The aggregation runs once an hour on one worker. Its
// pieces peak one after another or together at: the edge aggregation 512 MiB
// (spilling to disk beyond), the asset aggregation 512 MiB (likewise), the join
// 512 MiB (it falls back to a merge join beyond), and the id set 256 MiB (it
// fails beyond), 1.8 GiB in all, under the 2 GiB ceiling that leaves the
// server's other queries their memory. The reads touch at most 50 accounts of at
// most 4,200 rows each.
var (
	rollupAggregateSettings = map[string]any{
		"max_memory_usage":                   int64(2 << 30),
		"max_bytes_before_external_group_by": int64(512 << 20),
		"max_bytes_in_join":                  int64(512 << 20),
		"join_algorithm":                     "auto",
		"max_bytes_in_set":                   int64(256 << 20),
		"set_overflow_mode":                  "throw",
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
      AND id IN (
          SELECT src_id FROM graph_edges
          WHERE edge_type = 'defined_in' AND ` + graphschema.EdgeFreshnessCond + `
          GROUP BY src_id, dst_id
          HAVING argMax(JSONExtractString(properties, 'rule'), synced_at) IN (` + quotedCSV(IaCAttributionRules) + `))
    GROUP BY id
    HAVING acct != ''
) AS owners ON strongest.id = owners.asset_id
GROUP BY acct, repo, repo_path
ORDER BY resources DESC, acct, repo, repo_path
LIMIT ?
`

const insertAccountIaCRollup = `INSERT INTO account_iac_rollup (account_id, repo, repo_path, resources, samples, newest_seen, computed_at)`

// accountIaCRollupRead returns the rows of each account's newest run, marker
// included: the account's newest marker names the run, and only rows stamped
// with its computed_at are read, so a repo the latest run dropped never comes
// back. The sorting key starts with account_id, so both IN lists prune on the
// primary key.
const accountIaCRollupRead = `
SELECT t.account_id, t.repo, t.repo_path, t.resources, t.samples, t.newest_seen, t.computed_at
FROM account_iac_rollup AS t
INNER JOIN (
    SELECT account_id, max(computed_at) AS run_at
    FROM account_iac_rollup
    WHERE account_id IN (%[1]s) AND repo = '` + RollupRunMarker + `'
    GROUP BY account_id
) AS runs ON t.account_id = runs.account_id AND t.computed_at = runs.run_at
WHERE t.account_id IN (%[1]s)
LIMIT ?
`

// attributedAccounts lists, in account order after a cursor, the accounts whose
// newest run is recent and holds at least a minimum number of resources.
var attributedAccounts = fmt.Sprintf(`
SELECT t.account_id AS account, sum(t.resources) AS total
FROM account_iac_rollup AS t
INNER JOIN (
    SELECT account_id, max(computed_at) AS run_at
    FROM account_iac_rollup
    WHERE account_id > ? AND repo = '`+RollupRunMarker+`'
    GROUP BY account_id
    HAVING run_at > now() - INTERVAL %d SECOND
) AS runs ON t.account_id = runs.account_id AND t.computed_at = runs.run_at
WHERE t.account_id > ? AND t.repo NOT IN ('', '`+RollupRunMarker+`')
GROUP BY t.account_id
HAVING total >= ?
ORDER BY account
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

// RollupReadLimit is the most rows a read of n accounts returns: each account's
// data rows are at most MaxRollupRepos repos of MaxRollupPaths+1 rows, the
// sentinel and the marker. A read that returns this many may have been cut.
func RollupReadLimit(n int) int { return n * (MaxRollupRepos*(MaxRollupPaths+1) + 2) }

// AccountIaCRollup reads the rows of each account's newest run, at most limit.
func (r *CHRepo) AccountIaCRollup(ctx context.Context, accounts []string, limit int) ([]RollupRow, error) {
	if len(accounts) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(r.ch.WithQuerySettings(ctx, rollupReadSettings), rollupReadTimeout)
	defer cancel()
	keys, args := dbutil.CHIn(accounts)
	args = append(append(args, args...), limit)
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
	}, attributedAccounts, after, after, minResources, limit)
	if err != nil {
		return nil, fmt.Errorf("AttributedAccounts: %w", err)
	}
	return out, nil
}
