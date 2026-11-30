package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/db"
)

const factorBatchBytes = 4 * 1024 * 1024

// WriteFactorBatch writes a bounded evaluated work unit. The byte budget covers
// serialized row payloads; native buffers and Go allocation are additional.
func (r *SignalCHRepo) WriteFactorBatch(ctx context.Context, rows []FactorWrite) error {
	if len(rows) > MaxBatchFindings {
		return fmt.Errorf("WriteFactorBatch: %d rows exceeds %d", len(rows), MaxBatchFindings)
	}
	if len(rows) == 0 {
		return nil
	}
	encoded := make([]string, len(rows))
	bytes := 0
	for i, row := range rows {
		if row.FindingID == "" {
			return fmt.Errorf("WriteFactorBatch: empty finding ID")
		}
		b, err := json.Marshal(row.Score.Factors)
		if err != nil {
			return fmt.Errorf("WriteFactorBatch: marshal %s: %w", row.FindingID, err)
		}
		bytes += len(b) + 2*len(row.FindingID) + len(row.ResourceID) + 64
		if bytes > factorBatchBytes {
			return fmt.Errorf("WriteFactorBatch: payload exceeds %d bytes", factorBatchBytes)
		}
		encoded[i] = string(b)
	}
	ctx, cancel := db.WithWriteBudget(ctx, 5*time.Minute)
	defer cancel()
	now := time.Now()
	err := r.ch.Batch(ctx, insertSignals, func(b driver.Batch) error {
		for i, row := range rows {
			if err := b.Append(row.FindingID, row.FindingID, row.ResourceID, "enrich",
				row.Score.Value, string(row.Score.Band), encoded[i], now, now); err != nil {
				return fmt.Errorf("append factors %s: %w", row.FindingID, err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("WriteFactorBatch: %w", err)
	}
	return nil
}
