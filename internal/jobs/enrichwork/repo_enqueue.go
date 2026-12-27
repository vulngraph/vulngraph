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
	var changes []Input // each id's change, merged below with the pending row's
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
			changes = append(changes, input)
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
	pendingChange := make(map[string]Input, len(prior))
	for _, row := range prior {
		old[row.FindingID] = row.Source
		pendingChange[row.FindingID] = Input{ChangedAt: row.ChangeOriginMs, RunID: row.ChangeRunID, Origin: row.ChangeOrigin, ConnectorID: row.ChangeConnectorID}
	}
	var rowsDelta, bytesDelta [Shards]int32
	for i, id := range ids {
		shard := inputShards[i]
		if pending, ok := pendingChange[id]; ok && preferChange(pending, changes[i]) {
			changes[i] = withChangeOf(changes[i], pending)
		}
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
	limitRows, limitBytes := shardLimits(priority)
	var wake []river.InsertManyParams
	for i, state := range states {
		shard := shards[i]
		if state.Shard != shard {
			return fmt.Errorf("Enqueue: unordered shard accounting")
		}
		// Only growth is limited: a routine re-invalidation of rows already
		// pending in a shard above its routine limit still records its revision.
		if (rowsDelta[shard] > 0 && state.RowsPending+rowsDelta[shard] > limitRows) || (bytesDelta[shard] > 0 && state.BytesPending+bytesDelta[shard] > limitBytes) {
			return fmt.Errorf("Enqueue: shard %d: %w", shard, ErrFull)
		}
		adjust.RowsDeltas = append(adjust.RowsDeltas, rowsDelta[shard])
		adjust.BytesDeltas = append(adjust.BytesDeltas, bytesDelta[shard])
		// A row already pending more urgently keeps its lane, so the job woken
		// here may find nothing of its own and complete at once.
		wake = append(wake, laneOf(priority).wakeup(shard, priority))
	}
	params := sqlcgen.UpsertPendingEnrichmentBatchParams{Ids: ids, Sources: sources, Shards: inputShards, Priority: int16(priority)}
	for _, c := range changes {
		params.ChangeOrigins = append(params.ChangeOrigins, c.ChangedAt)
		params.ChangeRuns = append(params.ChangeRuns, c.RunID)
		params.ChangeKinds = append(params.ChangeKinds, c.Origin)
		params.ChangeConnectors = append(params.ChangeConnectors, c.ConnectorID)
	}
	if err := q.UpsertPendingEnrichmentBatch(ctx, params); err != nil {
		return fmt.Errorf("Enqueue: pending rows: %w", err)
	}
	if err := q.AdjustEnrichmentShards(ctx, adjust); err != nil {
		return fmt.Errorf("Enqueue: accounting: %w", err)
	}
	return ensureWakeups(ctx, tx, client, wake)
}
