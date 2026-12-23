package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const blastAccountsByIDs = `SELECT id, argMax(account_id, synced_at), argMax(type, synced_at) FROM assets WHERE id IN (%s) GROUP BY id`

// AccountTypesByIDs preserves ByIDs' current-version and missing-ID semantics,
// reading only the account and type: what account counting and its sentinel
// classification need, without tags, metadata or other fields.
func (r *CHRepo) AccountTypesByIDs(ctx context.Context, ids []string) (map[string]AccountType, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	batches, err := dbutil.CHStringBatches(ids)
	if err != nil {
		return nil, fmt.Errorf("AccountTypesByIDs: %w", err)
	}
	out := make(map[string]AccountType, len(ids))
	for _, batch := range batches {
		readCtx := ctx
		if len(batch) <= 64 {
			readCtx = r.ch.WithQuerySettings(readCtx, map[string]any{"max_threads": 1})
		}
		keys, args := dbutil.CHIn(batch)
		if err := r.ch.Select(readCtx, func(rows driver.Rows) error {
			for rows.Next() {
				var id string
				var at AccountType
				if err := rows.Scan(&id, &at.AccountID, &at.Type); err != nil {
					return err
				}
				out[id] = at
			}
			return rows.Err()
		}, fmt.Sprintf(blastAccountsByIDs, keys), args...); err != nil {
			return nil, fmt.Errorf("AccountTypesByIDs: %w", err)
		}
	}
	return out, nil
}
