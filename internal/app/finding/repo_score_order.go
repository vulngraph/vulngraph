package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// selectEnrichedSince counts at most one enrichment row written after a time:
// whether any finding has been re-scored since then. It reads one column of
// finding_enrichment and stops at the first match.
const selectEnrichedSince = `SELECT count() FROM (
 SELECT 1 FROM finding_enrichment WHERE enriched_at > fromUnixTimestamp64Milli(toInt64(?)) LIMIT 1
)`

// EnrichedSince reports whether any finding was enriched after t. The time is
// bound as epoch milliseconds: a time.Time binds as a seconds DateTime and
// would miss rows written in t's own second.
func (r *CHRepo) EnrichedSince(ctx context.Context, t time.Time) (bool, error) {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var n uint64
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, selectEnrichedSince, t.UnixMilli())
	if err != nil {
		return false, fmt.Errorf("EnrichedSince: %w", err)
	}
	return n > 0, nil
}
