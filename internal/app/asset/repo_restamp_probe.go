package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// assetsWrittenSince counts which of the given asset ids have any stored version
// written at or after a time (synced_at is set by the insert, not by the
// producer). No FINAL and no argMax: one version is enough to show that write
// reached this table.
const assetsWrittenSince = `SELECT uniqExact(id) FROM assets WHERE id IN (%s) AND synced_at >= ?`

// CountAssetsWrittenSince reports how many of ids have a row written at or
// after since. Bounded by the caller to a small sample.
func (r *CHRepo) CountAssetsWrittenSince(ctx context.Context, ids []string, since time.Time) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	placeholders, args := dbutil.CHIn(ids)
	var n uint64
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		if rows.Next() {
			if err := rows.Scan(&n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, fmt.Sprintf(assetsWrittenSince, placeholders), append(args, since)...)
	if err != nil {
		return 0, fmt.Errorf("CountAssetsWrittenSince: %w", err)
	}
	if err := qCtx.Err(); err != nil {
		return 0, fmt.Errorf("CountAssetsWrittenSince: query deadline: %w", err)
	}
	return int(n), nil //nolint:gosec // bounded by len(ids)
}
