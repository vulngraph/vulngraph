package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// ResourceCounts counts one resource's open findings: the set List returns
// for its ResourceID, counted rather than paged. Total, Critical and KEV
// count every open finding; Alerts counts the alert-only ones among them
// (Finding.AlertOnly), and BySeverity counts the others by severity.
type ResourceCounts struct {
	Total, Critical, KEV int
	Alerts               int
	BySeverity           map[Severity]int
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
const openCountsByResource = `SELECT count() AS total, countIf(f.sev = 'critical') AS critical, countIf(fe.kev != 0) AS kev,
		countIf(f.alert) AS alerts,
		countIf(NOT f.alert AND f.sev = 'critical') AS sev_critical, countIf(NOT f.alert AND f.sev = 'high') AS sev_high,
		countIf(NOT f.alert AND f.sev = 'medium') AS sev_medium, countIf(NOT f.alert AND f.sev = 'low') AS sev_low,
		countIf(NOT f.alert AND f.sev = 'info') AS sev_info
	FROM (
		SELECT id, argMax(severity, synced_at) AS sev,
			argMax(source, synced_at) = '` + AlertOnlySource + `' OR startsWith(id, '` + AlertOnlyIDPrefix + `') AS alert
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
	var total, critical, kev, alerts, sevCritical, sevHigh, sevMedium, sevLow, sevInfo uint64
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		if !rows.Next() {
			return fmt.Errorf("no count row")
		}
		if err := rows.Scan(&total, &critical, &kev, &alerts, &sevCritical, &sevHigh, &sevMedium, &sevLow, &sevInfo); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
		return rows.Err()
	}, openCountsByResource, resourceID, resourceID, resourceID)
	if err != nil {
		return ResourceCounts{}, fmt.Errorf("OpenCountsByResource: %w", err)
	}
	by := map[Severity]int{}
	for sev, n := range map[Severity]uint64{SeverityCritical: sevCritical, SeverityHigh: sevHigh, SeverityMedium: sevMedium, SeverityLow: sevLow, SeverityInfo: sevInfo} {
		if n > 0 {
			by[sev] = int(n)
		}
	}
	return ResourceCounts{Total: int(total), Critical: int(critical), KEV: int(kev), Alerts: int(alerts), BySeverity: by}, nil
}
