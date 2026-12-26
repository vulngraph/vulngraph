package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// selectLastLoggedValues reads, per asset and field, the newest non-empty
// new_value the change log holds. An empty new_value is skipped: for a key
// written only when read (UnknownWhenAbsent) it can only be an "→ ∅" row an
// earlier version wrote for a sync that did not read the key.
const selectLastLoggedValues = `SELECT asset_id, field, argMax(new_value, changed_at)
	FROM asset_change_log
	WHERE asset_id IN (%s) AND field IN (%s) AND new_value != ''
	GROUP BY asset_id, field`

// LastLoggedValues returns, per asset id, the newest non-empty logged value
// of each of fields ("meta:<key>"). An asset or field with none is absent.
func (r *CHRepo) LastLoggedValues(ctx context.Context, ids, fields []string) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	if len(ids) == 0 || len(fields) == 0 {
		return out, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	idIn, idArgs := dbutil.CHIn(ids)
	fieldIn, fieldArgs := dbutil.CHIn(fields)
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, field, value string
			if err := rows.Scan(&id, &field, &value); err != nil {
				return fmt.Errorf("scan last logged value: %w", err)
			}
			if out[id] == nil {
				out[id] = map[string]string{}
			}
			out[id][field] = value
		}
		return rows.Err()
	}, fmt.Sprintf(selectLastLoggedValues, idIn, fieldIn), append(idArgs, fieldArgs...)...)
	if err != nil {
		return nil, fmt.Errorf("LastLoggedValues: %w", err)
	}
	return out, nil
}
