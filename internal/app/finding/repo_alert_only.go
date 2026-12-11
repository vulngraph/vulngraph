package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// openAlertOnlySince lists the open alert-only findings first detected at or
// after a time: the runtime alerts the delivery sweep re-checks. source leads
// the (source, id) key, so the read touches the runtime_sensor rows only.
const openAlertOnlySince = `SELECT id FROM findings
	WHERE source = '` + AlertOnlySource + `'
	GROUP BY id
	HAVING min(detected_at) >= ? AND argMax(resolved_at, synced_at) < toDateTime('2000-01-01 00:00:00')
	ORDER BY id LIMIT ?`

// OpenAlertOnlySince returns the ids of the open alert-only findings first
// detected at or after since. A result that reaches limit is an error, never
// a truncation: the caller would read the missing ids as nothing to send.
func (r *CHRepo) OpenAlertOnlySince(ctx context.Context, since time.Time, limit int) ([]string, error) {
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
	}, openAlertOnlySince, since.UTC(), limit+1)
	if err != nil {
		return nil, fmt.Errorf("OpenAlertOnlySince: %w", err)
	}
	if len(ids) > limit {
		return nil, fmt.Errorf("OpenAlertOnlySince: more than %d: %w", limit, ErrResultTooLarge)
	}
	return ids, nil
}
