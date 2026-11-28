package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/ext"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const firstObservationsByIDs = `SELECT id,min(discovered_at), ` + firstDiscoveredAtAgg + ` FROM assets WHERE id IN (%s) GROUP BY id`

// A narrow result has only an ID and two dates. Native external data keeps
// these larger ID batches out of interpolated SQL; both rows and bytes remain
// bounded. Full asset hydration retains the existing smaller batches.
const observationHistoryBatchRows = 10000

// FirstObservationsByIDs uses ByIDs' timestamp aggregates and unknown-date
// rules, without selecting metadata, tags or enrichment outputs.
func (r *CHRepo) FirstObservationsByIDs(ctx context.Context, ids []string) (map[string]time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	batches, err := observationHistoryBatches(ids)
	if err != nil {
		return nil, fmt.Errorf("FirstObservationsByIDs: %w", err)
	}
	dates := make(map[string]time.Time, len(ids))
	for _, batch := range batches {
		readCtx := ctx
		if len(batch) <= 64 {
			readCtx = r.ch.WithQuerySettings(ctx, map[string]any{"max_threads": 1})
		}
		var keys string
		var args []any
		if len(ids) > pinFirstDiscoveredAtChunkSize {
			table, err := ext.NewTable("observation_ids", ext.Column("id", "String"))
			if err != nil {
				return nil, fmt.Errorf("FirstObservationsByIDs: external data: %w", err)
			}
			for _, id := range batch {
				if err := table.Append(id); err != nil {
					return nil, fmt.Errorf("FirstObservationsByIDs: external ID: %w", err)
				}
			}
			readCtx = clickhouse.Context(readCtx, clickhouse.WithExternalTable(table))
			keys, args = "SELECT id FROM observation_ids", nil
		} else {
			keys, args = dbutil.CHIn(batch)
		}
		if err := r.ch.Select(readCtx, func(rows driver.Rows) error {
			for rows.Next() {
				var id string
				var observed, first time.Time
				if err := rows.Scan(&id, &observed, &first); err != nil {
					return err
				}
				dates[id] = earliest(observed, first)
			}
			return rows.Err()
		}, fmt.Sprintf(firstObservationsByIDs, keys), args...); err != nil {
			return nil, fmt.Errorf("FirstObservationsByIDs: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("FirstObservationsByIDs: %w", err)
	}
	return dates, nil
}

func observationHistoryBatches(ids []string) ([][]string, error) {
	if len(ids) <= pinFirstDiscoveredAtChunkSize {
		return dbutil.CHStringBatches(ids)
	}
	const maxBytes, maxIDBytes = 1 << 20, 32 << 10
	seen := make(map[string]bool, len(ids))
	var batches [][]string
	var batch []string
	bytes := 0
	for _, id := range ids {
		if seen[id] {
			continue
		}
		if len(id) > maxIDBytes {
			return nil, fmt.Errorf("identifier exceeds bounded query size")
		}
		seen[id] = true
		if len(batch) == observationHistoryBatchRows || bytes+len(id) > maxBytes {
			batches = append(batches, batch)
			batch, bytes = nil, 0
		}
		batch = append(batch, id)
		bytes += len(id)
	}
	if len(batch) > 0 {
		batches = append(batches, batch)
	}
	return batches, nil
}
