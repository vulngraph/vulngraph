package jobs

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type enrichBatchInserter interface {
	InsertMany(context.Context, []river.InsertManyParams) ([]*rivertype.JobInsertResult, error)
}

// Preserve priority and args-level uniqueness while bounding allocation and each
// transaction. A failed batch is retried by the periodic finding sweep.
func insertEnrichBatches(ctx context.Context, client enrichBatchInserter, found []finding.Finding, priority int) error {
	if pending := enrichwork.FromContext(ctx); pending != nil {
		riverClient, ok := client.(*river.Client[pgx.Tx])
		if !ok {
			return fmt.Errorf("insertEnrichBatches: transactional client unavailable")
		}
		err := admitEnrichmentKeys(ctx, len(found), func(i int) (enrichwork.Input, bool) {
			return enrichwork.Input{ID: found[i].ID, Source: found[i].Source}, true
		}, func(_ int, inputs []enrichwork.Input) error {
			return pending.Enqueue(ctx, riverClient, inputs, priority)
		})
		if err != nil {
			return fmt.Errorf("insertEnrichBatches: %w", err)
		}
		return nil
	}
	const batchSize = 500
	var batchErr error
	opts := &river.InsertOpts{Priority: priority}
	for start := 0; start < len(found); start += batchSize {
		if ctx.Err() != nil {
			return errors.Join(batchErr, ctx.Err())
		}
		batch := found[start:min(start+batchSize, len(found))]
		params := make([]river.InsertManyParams, 0, len(batch))
		for _, f := range batch {
			params = append(params, river.InsertManyParams{Args: EnrichArgs{FindingID: f.ID}, InsertOpts: opts})
		}
		if _, err := client.InsertMany(ctx, params); err != nil {
			batchErr = errors.Join(batchErr, err)
			log.FromContext(ctx).Error().Err(err).Int("findings", len(batch)).Msg("enqueue enrich batch failed; periodic sweep will retry")
		}
	}
	return batchErr
}
