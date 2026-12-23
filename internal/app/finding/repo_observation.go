package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/ext"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/db"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const (
	firstObservationsByIDs = `SELECT id,argMax(detected_at,synced_at), minIf(first_detected_at,first_detected_at > toDateTime(0)) FROM findings WHERE id IN (%s) GROUP BY id`
	// storedObservationsByIDs is firstObservationsByIDs plus the latest stored
	// change-gate inputs (the columns enrichmentCheckPageQuery projects).
	storedObservationsByIDs = `SELECT id,argMax(source,synced_at),argMax(detected_at,synced_at),
		minIf(first_detected_at,first_detected_at > toDateTime(0)),argMax(type,synced_at),
		argMax(severity,synced_at),argMax(resource_id,synced_at),argMax(check_id,synced_at),
		argMax(resolved_at,synced_at),argMax(mapFilter((k,v)->has(?,k),tags),synced_at),
		argMax(last_observed_at,synced_at),argMax(region,synced_at),argMax(resource_type,synced_at)
		FROM findings WHERE id IN (%s) GROUP BY id`
	insertFindingChanges = `INSERT INTO finding_changes (batch, id, source, changed_at)`
	findingChangesPage   = `SELECT id, argMax(source, changed_at) FROM finding_changes
		WHERE batch = ? AND id > ? GROUP BY batch, id ORDER BY batch, id LIMIT ?`
)

// A narrow result has only an ID and two dates. Native external data keeps
// these larger ID batches out of interpolated SQL; both rows and bytes remain
// bounded. Full finding hydration retains the existing smaller batches.
const observationHistoryBatchRows = 10000

// FirstObservationsByIDs uses ByIDs' timestamp aggregates and unknown-date
// rules, without selecting metadata, tags or enrichment outputs.
func (r *CHRepo) FirstObservationsByIDs(ctx context.Context, ids []string) (map[string]time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	dates := make(map[string]time.Time, len(ids))
	err := r.selectObservations(ctx, ids, firstObservationsByIDs, nil, func(rows driver.Rows) error {
		var id string
		var observed, first time.Time
		if err := rows.Scan(&id, &observed, &first); err != nil {
			return err
		}
		dates[id] = earliest(observed, first)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("FirstObservationsByIDs: %w", err)
	}
	return dates, nil
}

// StoredObservationsByIDs adds the stored change-gate inputs to the same
// bounded history read, so a producer can tell a re-observation from a change
// without hydrating full rows. Only the named metadata keys are returned; at
// least one is required, so the key filter is never an untyped empty array.
func (r *CHRepo) StoredObservationsByIDs(ctx context.Context, ids, metadataKeys []string) (map[string]StoredObservation, error) {
	if len(metadataKeys) < 1 || len(metadataKeys) > 16 {
		return nil, fmt.Errorf("StoredObservationsByIDs: 1..16 metadata keys required")
	}
	ctx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	stored := make(map[string]StoredObservation, len(ids))
	err := r.selectObservations(ctx, ids, storedObservationsByIDs, []any{metadataKeys}, func(rows driver.Rows) error {
		var id, severity string
		var row StoredObservation
		var observed, first, resolved time.Time
		if err := rows.Scan(&id, &row.Source, &observed, &first, &row.Type, &severity, &row.ResourceID, &row.CheckID, &resolved, &row.Metadata, &row.LastObserved, &row.Region, &row.ResourceType); err != nil {
			return err
		}
		row.Severity, row.FirstSeen = Severity(severity), earliest(observed, first)
		row.Resolved = Finding{ResolvedAt: resolved}.Resolved()
		stored[id] = row
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("StoredObservationsByIDs: %w", err)
	}
	return stored, nil
}

// selectObservations runs one id-keyed history query over bounded id batches.
// query takes its id set as %s; lead are the arguments that precede it.
func (r *CHRepo) selectObservations(ctx context.Context, ids []string, query string, lead []any, scan func(driver.Rows) error) error {
	batches, err := observationHistoryBatches(ids)
	if err != nil {
		return err
	}
	for _, batch := range batches {
		readCtx := ctx
		if len(batch) <= 64 {
			readCtx = r.ch.WithQuerySettings(ctx, map[string]any{"max_threads": 1})
		}
		var keys string
		args := append([]any{}, lead...)
		if len(ids) > 500 {
			table, err := ext.NewTable("observation_ids", ext.Column("id", "String"))
			if err != nil {
				return fmt.Errorf("external data: %w", err)
			}
			for _, id := range batch {
				if err := table.Append(id); err != nil {
					return fmt.Errorf("external ID: %w", err)
				}
			}
			readCtx = clickhouse.Context(readCtx, clickhouse.WithExternalTable(table))
			keys = "SELECT id FROM observation_ids"
		} else {
			var idArgs []any
			keys, idArgs = dbutil.CHIn(batch)
			args = append(args, idArgs...)
		}
		if err := r.ch.Select(readCtx, func(rows driver.Rows) error {
			for rows.Next() {
				if err := scan(rows); err != nil {
					return err
				}
			}
			return rows.Err()
		}, fmt.Sprintf(query, keys), args...); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func observationHistoryBatches(ids []string) ([][]string, error) {
	if len(ids) <= 500 {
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

// RecordChanges stores the findings one observation batch changed. Only
// identifiers are written; a repeated write of the same batch is idempotent.
func (r *CHRepo) RecordChanges(ctx context.Context, batch string, refs []ObservedRef) error {
	if batch == "" {
		return fmt.Errorf("RecordChanges: batch required")
	}
	ctx, cancel := db.WithWriteBudget(ctx, findingWriteBudget)
	defer cancel()
	now := r.now()
	for start := 0; start < len(refs); start += observationHistoryBatchRows {
		chunk := refs[start:min(start+observationHistoryBatchRows, len(refs))]
		err := r.ch.Batch(ctx, insertFindingChanges, func(b driver.Batch) error {
			for _, ref := range chunk {
				if err := b.Append(batch, ref.ID, ref.Source, now); err != nil {
					return fmt.Errorf("append change %s: %w", ref.ID, err)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("RecordChanges: %w", err)
		}
	}
	return nil
}

// RecordPeerChanges copies only open finding IDs and sources into the durable
// change batch. A dense resource never sends its sibling payloads (or even
// the complete ID list) through the worker. An old resource row discovers a
// candidate only; the globally latest row decides membership and resolution.
func (r *CHRepo) RecordPeerChanges(ctx context.Context, batch string, resources []string) error {
	if batch == "" {
		return fmt.Errorf("RecordPeerChanges: batch required")
	}
	// Consistent: the peers include findings the same ingest just inserted.
	ctx = r.ch.WithQuerySettings(dbutil.ReadOwnWrites(ctx), map[string]any{"enable_shared_storage_snapshot_in_query": 1})
	chunks, err := dbutil.CHStringBatches(resources)
	if err != nil {
		return fmt.Errorf("RecordPeerChanges: %w", err)
	}
	for _, chunk := range chunks {
		keys, ids := dbutil.CHIn(chunk)
		query := insertFindingChanges + fmt.Sprintf(` SELECT ?, id, v.2, now64(3) FROM (
			SELECT id, argMax(tuple(resource_id, source, resolved_at), synced_at) AS v
			FROM findings WHERE `+NotAlertOnlyCond+` AND id IN (SELECT id FROM findings WHERE resource_id IN (%s) AND `+NotAlertOnlyCond+`)
			GROUP BY id) WHERE v.1 IN (%s) AND toYear(v.3) <= 2000`, keys, keys)
		args := append([]any{batch}, ids...)
		if err := r.ch.Exec(ctx, query, append(args, ids...)...); err != nil {
			return fmt.Errorf("RecordPeerChanges: %w", err)
		}
	}
	return nil
}

// ChangesPage reads one key-ordered page of a batch after a cursor. The batch
// is the leading key, so the read touches that batch's rows only.
func (r *CHRepo) ChangesPage(ctx context.Context, batch, after string, limit int) ([]ObservedRef, error) {
	if batch == "" || limit < 1 || limit > 1024 {
		return nil, fmt.Errorf("ChangesPage: batch required, limit 1..1024")
	}
	// Consistent: the batch was written by RecordChanges on another connection,
	// and the caller treats a short page as the end of the batch.
	ctx, cancel := context.WithTimeout(dbutil.ReadOwnWrites(ctx), batchReadTimeout)
	defer cancel()
	ctx = r.ch.WithQuerySettings(ctx, map[string]any{"optimize_aggregation_in_order": 1, "aggregation_in_order_max_block_bytes": 4 << 20, "max_block_size": 4096})
	var page []ObservedRef
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var ref ObservedRef
			if err := rows.Scan(&ref.ID, &ref.Source); err != nil {
				return err
			}
			page = append(page, ref)
		}
		return rows.Err()
	}, findingChangesPage, batch, after, limit)
	if err != nil {
		return nil, fmt.Errorf("ChangesPage: %w", err)
	}
	return page, nil
}
