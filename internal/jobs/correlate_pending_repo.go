package jobs

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// correlatePendingWriteTimeout bounds a sync's invalidation write on a
// context detached from the job's, like recordSyncTimeout: the sync's own
// writes have landed, so the record of what they changed must land too even
// when the shutdown soft stop is cancelling the job.
const correlatePendingWriteTimeout = 5 * time.Second

// correlateInvalidations is where a sync completion records the asset ids it
// changed, for the coalescer to turn into partial correlates. run is the
// sync run that changed them and its change origin (zero when none).
type correlateInvalidations interface {
	Add(ctx context.Context, ids []string, run changeRun) error
}

// correlatePendingRepo is the Postgres store behind the correlate coalescer
// (migration 00063): writers upsert, the coalescer claims and enqueues in one
// transaction.
type correlatePendingRepo struct{ pool *pgxpool.Pool }

func newCorrelatePendingRepo(pool *pgxpool.Pool) *correlatePendingRepo {
	return &correlatePendingRepo{pool: pool}
}

// Add records ids as pending. They are sorted and deduplicated first so
// concurrent writers lock rows in the same order, and written in chunks of
// maxPartialCorrelateIDs so one large sync is several bounded statements.
func (r *correlatePendingRepo) Add(ctx context.Context, ids []string, run changeRun) error {
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	q := sqlcgen.New(r.pool)
	for chunk := range slices.Chunk(ids, maxPartialCorrelateIDs) {
		if err := q.UpsertCorrelatePending(ctx, sqlcgen.UpsertCorrelatePendingParams{RunID: run.ID, RunOrigin: run.Origin, RunOriginMs: run.OriginMs, Ids: chunk}); err != nil {
			return fmt.Errorf("correlatePendingRepo.Add: %w", err)
		}
	}
	return nil
}

// flush runs one coalescer pass in a single transaction: take the drain lock,
// read the pending stats, claim up to one partial's worth of ids, decide, and
// enqueue with InsertTx before the claim commits. Any error, or a decision to
// keep collecting, rolls the claim back, so the rows stay pending.
func (r *correlatePendingRepo) flush(ctx context.Context, client correlateClient) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("correlate flush: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	enqueued, err := flushCorrelatePendingTx(ctx, tx, client)
	if err != nil || !enqueued {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("correlate flush: commit: %w", err)
	}
	return nil
}

// flushCorrelatePendingTx reports whether the transaction holds a claim to
// commit. A false return with no error means nothing to do: another process
// holds the drain lock, nothing is pending, or the batch is still collecting.
func flushCorrelatePendingTx(ctx context.Context, tx pgx.Tx, client correlateClient) (bool, error) {
	q := sqlcgen.New(tx)
	locked, err := q.TryLockCorrelatePending(ctx)
	if err != nil {
		return false, fmt.Errorf("correlate flush: lock: %w", err)
	}
	if !locked {
		return false, nil
	}
	row, err := q.CorrelatePendingStats(ctx)
	if err != nil {
		return false, fmt.Errorf("correlate flush: stats: %w", err)
	}
	stats := correlatePendingStats{
		rows: int(row.Pending), bytes: int(row.Bytes),
		oldest: row.Oldest, lastAdd: row.LastSeen, now: row.ReadAt,
	}
	if stats.rows == 0 || stats.settling() {
		return false, nil
	}
	// The claim comes before the queue checks, as the in-memory drain did: a
	// pending full sweep seen after the claim covers every claimed row.
	claimed, err := q.ClaimCorrelatePending(ctx, maxPartialCorrelateIDs+1)
	if err != nil {
		return false, fmt.Errorf("correlate flush: claim: %w", err)
	}
	if len(claimed) == 0 {
		return false, nil
	}
	ids, runIDs := claimedIDs(claimed)
	action, err := planCorrelateFlush(ctx, stats, ids, client)
	if err != nil {
		return false, err
	}
	switch action {
	case flushHold:
		return false, nil
	case flushDrop:
	case flushFull:
		if _, err := client.InsertTx(ctx, tx, CorrelateArgs{}, nil); err != nil {
			return false, fmt.Errorf("correlate flush: enqueue full follow-up: %w", err)
		}
	default:
		if _, err := client.InsertTx(ctx, tx, CorrelateArgs{ChangedIDs: ids, RunIDs: runIDs}, nil); err != nil {
			return false, fmt.Errorf("correlate flush: enqueue partial of %d ids: %w", len(ids), err)
		}
	}
	log.FromContext(ctx).Info().Str("action", action.String()).Int("changed_ids", len(ids)).
		Ints64("sync_run_ids", runIDs).Msg("correlate coalescer: flushed")
	return true, nil
}

// claimedIDs splits a claim into its sorted asset ids and the distinct sync
// runs behind them, at most maxCorrelateRunIDs of them (the lowest, so the
// oldest runs). A row with no run names none.
func claimedIDs(claimed []sqlcgen.ClaimCorrelatePendingRow) (ids []string, runIDs []int64) {
	ids = make([]string, len(claimed))
	for i, row := range claimed {
		ids[i] = row.AssetID
		if row.RunID > 0 {
			runIDs = append(runIDs, row.RunID)
		}
	}
	slices.Sort(ids)
	runIDs = slices.Compact(slices.Sorted(slices.Values(runIDs)))
	return ids, runIDs[:min(len(runIDs), maxCorrelateRunIDs)]
}
