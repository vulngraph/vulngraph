package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// openScopedIDsBehindCutoffQ is openKEVIDsBehindCutoffQ's walk over every open finding, narrowed to the findings
// of a logic bump's hot scope (enrichcache.LogicVersionHotScope): those whose
// source or check id is listed. The scope filters before the argMax collapse,
// which is exact because a finding's source and check id never change; source
// leads the table's key and check_id has a bloom index (idx_check_id), so the
// read skips most of the table. Formatted with two dbutil.CHIn lists.
const openScopedIDsBehindCutoffQ = `SELECT legacy.id FROM (
	SELECT id,
		argMax(resolved_at, synced_at) AS res
	FROM findings WHERE ` + NotAlertOnlyCond + ` AND (source IN (%s) OR check_id IN (%s)) GROUP BY source, id
) legacy
LEFT JOIN (
	SELECT id, max(enriched_at) AS enr FROM finding_enrichment GROUP BY id
) fe ON legacy.id = fe.id
WHERE res < toDateTime('2000-01-01') AND fe.enr < ? AND legacy.id > ?
ORDER BY legacy.id ASC LIMIT ?`

// OpenScopedIDsBehindCutoff is OpenKEVIDsBehindCutoff's walk over the open findings
// whose source or check id is listed. Both lists empty is no scope: nothing.
func (r *CHRepo) OpenScopedIDsBehindCutoff(ctx context.Context, cutoff time.Time, sources, checkIDs []string, afterID string, limit int) ([]string, error) {
	if limit <= 0 || (len(sources) == 0 && len(checkIDs) == 0) {
		return nil, nil
	}
	// An empty list matches nothing: no finding has an empty source or check id.
	if len(sources) == 0 {
		sources = []string{""}
	}
	if len(checkIDs) == 0 {
		checkIDs = []string{""}
	}
	sourcePH, sourceArgs := dbutil.CHIn(sources)
	checkPH, checkArgs := dbutil.CHIn(checkIDs)
	args := append(append(sourceArgs, checkArgs...), cutoff, afterID, limit)

	ctx, cancel := context.WithTimeout(ctx, reenrichPageTimeout)
	defer cancel()
	var out []string
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out = append(out, id)
		}
		return rows.Err()
	}, fmt.Sprintf(openScopedIDsBehindCutoffQ, sourcePH, checkPH), args...)
	if err != nil {
		return nil, fmt.Errorf("OpenScopedIDsBehindCutoff: %w", err)
	}
	return out, nil
}
