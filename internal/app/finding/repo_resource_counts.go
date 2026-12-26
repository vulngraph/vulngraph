package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// ResourceCounts counts one resource's open findings: the set List returns
// for its ResourceID, counted rather than paged.
type ResourceCounts struct {
	Total, Critical, KEV int
}

// openCountsByResource counts a resource's open findings by severity and
// KEV in one read: the set byResourceIDsQuery lists, counted. The candidate
// subquery prunes to ids that ever had a row on the resource; the findings
// side then collapses ALL versions of each candidate by argMax (a filtered
// read, so never FINAL) and keeps an id only while its latest row is still on
// the resource and open, so a finding that moved off does not count while its
// stale rows linger. The enrichment side is scoped to the same candidates, so
// neither aggregates the table. Args: the resource id three times, in text
// order (candidates, latest resource, enrichment scope).
const openCountsByResource = `SELECT count() AS total, countIf(f.sev = 'critical') AS critical, countIf(fe.kev != 0) AS kev
	FROM (
		SELECT id, argMax(severity, synced_at) AS sev
		FROM findings WHERE id IN (SELECT id FROM findings WHERE resource_id = ?)
		GROUP BY id
		HAVING argMax(resource_id, synced_at) = ?
			AND argMax(resolved_at, synced_at) < toDateTime('2000-01-01 00:00:00')
	) f
	LEFT JOIN (
		SELECT id, argMax(known_exploited, enriched_at) AS kev
		FROM finding_enrichment
		WHERE id IN (SELECT id FROM findings WHERE resource_id = ?)
		GROUP BY id
	) fe ON f.id = fe.id`

// OpenCountsByResource counts a resource's open findings in one query.
func (r *CHRepo) OpenCountsByResource(ctx context.Context, resourceID string) (ResourceCounts, error) {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var total, critical, kev uint64
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		if !rows.Next() {
			return fmt.Errorf("no count row")
		}
		if err := rows.Scan(&total, &critical, &kev); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
		return rows.Err()
	}, openCountsByResource, resourceID, resourceID, resourceID)
	if err != nil {
		return ResourceCounts{}, fmt.Errorf("OpenCountsByResource: %w", err)
	}
	return ResourceCounts{Total: int(total), Critical: int(critical), KEV: int(kev)}, nil
}
