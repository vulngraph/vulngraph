package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

const (
	insertSweep = `INSERT INTO correlate_sweeps (rule,view_version)`
	latestSweep = `SELECT view_version, completed_at FROM correlate_sweeps WHERE rule = ?
 ORDER BY completed_at DESC LIMIT 1` + readOwnWrites
)

// RecordSweep marks that the full sweep of rule, whose inventory view was taken
// at viewVersion, completed. Only a full sweep calls it, after its edges,
// annotations and withdrawals were all written.
func (r *CHRepo) RecordSweep(ctx context.Context, rule string, viewVersion time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := r.ch.Batch(ctx, insertSweep, func(b driver.Batch) error {
		return b.Append(rule, viewVersion)
	}); err != nil {
		return fmt.Errorf("RecordSweep: %w", err)
	}
	return nil
}

// LatestSweep is the newest completed full sweep of rule. The zero Sweep means
// none is on record. The read sees the latest write even on ClickHouse Cloud.
func (r *CHRepo) LatestSweep(ctx context.Context, rule string) (Sweep, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var out Sweep
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&out.ViewVersion, &out.CompletedAt); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, latestSweep, rule)
	if err != nil {
		return Sweep{}, fmt.Errorf("LatestSweep: %w", err)
	}
	return out, nil
}
