package enrichwork

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// One bounded request takes the same ascending shard locks as Ack/FinishSlice.
// Fetching prior inputs and updating rows/accounting in batches avoids four
// network round trips per shard. All checks precede writes; wakeups still share
// this transaction, and a full shard rolls back the entire request.
func enqueueGroups(ctx context.Context, tx pgx.Tx, client *river.Client[pgx.Tx], groups map[int16][]Input, priority int) error {
	if len(groups) == 0 {
		return nil
	}
	var shards []int16
	var ids, sources []string
	var inputShards []int16
	for shard := int16(0); shard < Shards; shard++ {
		batch := groups[shard]
		if len(batch) == 0 {
			continue
		}
		shards = append(shards, shard)
		for _, input := range batch {
			ids = append(ids, input.ID)
			sources = append(sources, input.Source)
			inputShards = append(inputShards, shard)
		}
	}
	q := sqlcgen.New(tx)
	states, err := q.LockEnrichmentShards(ctx, shards)
	if err != nil {
		return fmt.Errorf("Enqueue: lock shards: %w", err)
	}
	if len(states) != len(shards) {
		return fmt.Errorf("Enqueue: missing shard accounting")
	}
	prior, err := q.GetPendingEnrichmentInputs(ctx, ids)
	if err != nil {
		return fmt.Errorf("Enqueue: prior inputs: %w", err)
	}
	old := make(map[string]string, len(prior))
	for _, row := range prior {
		old[row.FindingID] = row.Source
	}
	var rowsDelta, bytesDelta [Shards]int32
	for i, id := range ids {
		shard := inputShards[i]
		if source, exists := old[id]; exists {
			if source != "" && sources[i] != "" && source != sources[i] {
				return fmt.Errorf("Enqueue: source changed for deterministic finding ID")
			}
			if sources[i] == "" {
				sources[i] = source
			} else {
				bytesDelta[shard] += int32(len(sources[i]) - len(source))
			}
		} else {
			rowsDelta[shard]++
			bytesDelta[shard] += int32(len(id) + len(sources[i]))
		}
	}
	adjust := sqlcgen.AdjustEnrichmentShardsParams{Shards: shards}
	var wake []river.InsertManyParams
	for i, state := range states {
		shard := shards[i]
		if state.Shard != shard {
			return fmt.Errorf("Enqueue: unordered shard accounting")
		}
		if state.RowsPending+rowsDelta[shard] > maxShardRows || state.BytesPending+bytesDelta[shard] > maxShardBytes {
			return fmt.Errorf("Enqueue: shard %d: %w", shard, ErrFull)
		}
		adjust.RowsDeltas = append(adjust.RowsDeltas, rowsDelta[shard])
		adjust.BytesDeltas = append(adjust.BytesDeltas, bytesDelta[shard])
		wake = append(wake, river.InsertManyParams{Args: EnrichBatchArgs{Shard: shard}, InsertOpts: &river.InsertOpts{Priority: priority}})
	}
	if err := q.UpsertPendingEnrichmentBatch(ctx, sqlcgen.UpsertPendingEnrichmentBatchParams{Ids: ids, Sources: sources, Shards: inputShards, Priority: int16(priority)}); err != nil {
		return fmt.Errorf("Enqueue: pending rows: %w", err)
	}
	if err := q.AdjustEnrichmentShards(ctx, adjust); err != nil {
		return fmt.Errorf("Enqueue: accounting: %w", err)
	}
	return ensureWakeups(ctx, tx, client, wake)
}
