package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// enrichReadTimeout bounds each narrow enrich read. They read a few columns of
// the granules one page touches, so anything near this is a stalled query.
const enrichReadTimeout = 20 * time.Second

// openPrivescCountsQ counts the open ciem_privesc findings on each of a set of
// resources, reading only the columns the count needs.
//
// The candidate subquery prunes by the resource_id bloom index and keeps only
// rows typed ciem_privesc, so a package's thousands of CVE findings never
// reach the outer read: for a resource with no privesc finding the outer read
// has no candidates at all. The outer read then collapses ALL versions of each
// candidate, under any source, so an id whose latest row moved off the
// resource, changed type or was resolved does not count: the latest row
// decides. Only six narrow columns are read (id, source, resource_id, type,
// resolved_at, synced_at), never the wide ones.
//
// The resource list binds twice, in text order. The cur_ aliases differ from
// the column names so no aggregate argument resolves to its own alias.
const openPrivescCountsQ = `SELECT cur_resource, count() FROM (
	SELECT id,
		argMax(resource_id, synced_at) AS cur_resource,
		argMax(type, synced_at)        AS cur_type,
		argMax(resolved_at, synced_at) AS cur_resolved
	FROM findings
	WHERE id IN (
		SELECT id FROM findings WHERE resource_id IN (%[1]s) AND type = '` + PrivescType + `' AND ` + NotAlertOnlyCond + `)
		AND ` + NotAlertOnlyCond + `
	GROUP BY id
)
WHERE cur_resource IN (%[1]s) AND cur_type = '` + PrivescType + `'
	AND cur_resolved < toDateTime('2000-01-01 00:00:00')
GROUP BY cur_resource`

// knownExploitedQ reads the current known_exploited flag of a set of
// findings. The flag lives only in finding_enrichment, which is ordered by id,
// so this is a primary-key lookup that never touches the wide findings rows.
// An id with no enrichment row is absent from the result: not flagged.
const knownExploitedQ = `SELECT id, argMax(known_exploited, enriched_at) FROM finding_enrichment
	WHERE id IN (%s) GROUP BY id`

// OpenPrivescCounts returns, per resource, how many open ciem_privesc
// findings it carries. A resource with none is absent from the map. Any
// batch failing fails the call: a partial map would read as "no privesc" on
// the resources it missed.
func (r *CHRepo) OpenPrivescCounts(ctx context.Context, resourceIDs []string) (map[string]int, error) {
	batches, err := dbutil.CHStringBatches(resourceIDs)
	if err != nil {
		return nil, fmt.Errorf("OpenPrivescCounts: %w", err)
	}
	out := make(map[string]int)
	for _, batch := range batches {
		if err := r.openPrivescCountsBatch(ctx, batch, out); err != nil {
			return nil, fmt.Errorf("OpenPrivescCounts: %w", err)
		}
	}
	return out, nil
}

func (r *CHRepo) openPrivescCountsBatch(ctx context.Context, resourceIDs []string, out map[string]int) error {
	qCtx, cancel := context.WithTimeout(ctx, enrichReadTimeout)
	defer cancel()
	keys, args := dbutil.CHIn(resourceIDs)
	return r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				resource string
				n        uint64
			)
			if err := rows.Scan(&resource, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out[resource] = int(n)
		}
		return rows.Err()
	}, fmt.Sprintf(openPrivescCountsQ, keys), append(args, args...)...)
}

// KnownExploited returns the ids among ids whose current enrichment carries
// the known_exploited flag. Any batch failing fails the call: an unread flag
// is not "not flagged".
func (r *CHRepo) KnownExploited(ctx context.Context, ids []string) (map[string]bool, error) {
	batches, err := dbutil.CHStringBatches(ids)
	if err != nil {
		return nil, fmt.Errorf("KnownExploited: %w", err)
	}
	out := make(map[string]bool)
	for _, batch := range batches {
		if err := r.knownExploitedBatch(ctx, batch, out); err != nil {
			return nil, fmt.Errorf("KnownExploited: %w", err)
		}
	}
	return out, nil
}

func (r *CHRepo) knownExploitedBatch(ctx context.Context, ids []string, out map[string]bool) error {
	qCtx, cancel := context.WithTimeout(ctx, enrichReadTimeout)
	defer cancel()
	keys, args := dbutil.CHIn(ids)
	return r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				id   string
				flag uint8
			)
			if err := rows.Scan(&id, &flag); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			if flag != 0 {
				out[id] = true
			}
		}
		return rows.Err()
	}, fmt.Sprintf(knownExploitedQ, keys), args...)
}
