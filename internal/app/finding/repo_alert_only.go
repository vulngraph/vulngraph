package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// openAlertOnlySince pages the open alert-only findings first detected at or
// after a time: the runtime alerts the delivery sweep re-checks. source leads
// the (source, id) key, and the detected_at prefilter keeps the aggregation to
// the window's findings instead of every alert ever raised; the HAVING still
// judges each candidate by all of its versions.
const openAlertOnlySince = `SELECT id FROM findings
	WHERE source = '` + AlertOnlySource + `' AND id > ? AND id IN (
		SELECT id FROM findings WHERE source = '` + AlertOnlySource + `' AND id > ? AND detected_at >= ?
	)
	GROUP BY id
	HAVING min(detected_at) >= ? AND argMax(resolved_at, synced_at) < toDateTime('2000-01-01 00:00:00')
	ORDER BY id LIMIT ?`

// OpenAlertOnlySince returns up to limit ids, in id order after the cursor
// after, of the open alert-only findings first detected at or after since. A
// short page is the end.
func (r *CHRepo) OpenAlertOnlySince(ctx context.Context, since time.Time, after string, limit int) ([]string, error) {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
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
	}, openAlertOnlySince, after, after, since.UTC(), since.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("OpenAlertOnlySince: %w", err)
	}
	return ids, nil
}
