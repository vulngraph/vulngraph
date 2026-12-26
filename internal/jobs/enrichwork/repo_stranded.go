package enrichwork

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// Depth is how many invalidations are pending across every shard: the batch
// path's enrich backlog. Queued River jobs are not part of it.
func (r *Repo) Depth(ctx context.Context) (int, error) {
	n, err := sqlcgen.New(r.pool).PendingEnrichmentDepth(ctx)
	if err != nil {
		return 0, fmt.Errorf("Depth: %w", err)
	}
	return int(n), nil
}

// Backlog reads every shard's pending rows and oldest admission age. Any
// error returns no Backlog, so a failed read never reads as an empty queue.
func (r *Repo) Backlog(ctx context.Context) (Backlog, error) {
	rows, err := sqlcgen.New(r.pool).PendingEnrichmentBacklog(ctx)
	if err != nil {
		return Backlog{}, fmt.Errorf("Backlog: %w", err)
	}
	shards := make([]ShardBacklog, 0, len(rows))
	for _, row := range rows {
		shards = append(shards, shardBacklog(row.Shard, row.PendingRows, row.OldestAdmittedAt, row.ReadAt))
	}
	return newBacklog(shards), nil
}

// ForwardStranded admits the legacy per-finding jobs of kind that have been
// available for longer than staleFor, each at its own priority, and deletes
// each job in the transaction that admits its finding. River fetches by
// priority, so a per-finding job queued below the batch wakeups is never
// fetched and never reaches Forward. A failed page rolls back with its jobs
// intact, and a second run finds only what is still stranded. findingID
// decodes a job's arguments. It returns how many jobs it forwarded.
func (r *Repo) ForwardStranded(ctx context.Context, client *river.Client[pgx.Tx], kind string, staleFor time.Duration, findingID func(encodedArgs []byte) (string, error)) (int, error) {
	before := time.Now().Add(-staleFor)
	total := 0
	for priority := 1; priority <= 4; priority++ {
		for {
			n, err := r.forwardStrandedPage(ctx, client, kind, before, findingID, priority)
			total += n
			if err != nil {
				return total, err
			}
			if n < PageRows {
				break
			}
		}
	}
	return total, nil
}

// forwardStrandedPage forwards one page at one priority. One priority per
// transaction keeps enqueueGroups' ascending shard locks a single sequence.
func (r *Repo) forwardStrandedPage(ctx context.Context, client *river.Client[pgx.Tx], kind string, before time.Time, findingID func([]byte) (string, error), priority int) (int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("ForwardStranded: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	deleted, err := client.JobDeleteManyTx(ctx, tx, river.NewJobDeleteManyParams().
		Kinds(kind).States(rivertype.JobStateAvailable).Priorities(int16(priority)).
		Where("scheduled_at < @before", river.NamedArgs{"before": before}).
		First(PageRows))
	if err != nil {
		return 0, fmt.Errorf("ForwardStranded: delete: %w", err)
	}
	if len(deleted.Jobs) == 0 {
		return 0, nil
	}
	inputs := make([]Input, 0, len(deleted.Jobs))
	for _, job := range deleted.Jobs {
		id, err := findingID(job.EncodedArgs)
		if err != nil {
			return 0, fmt.Errorf("ForwardStranded: job %d: %w", job.ID, err)
		}
		inputs = append(inputs, Input{ID: id})
	}
	groups, err := groupInputs(inputs, priority)
	if err != nil {
		return 0, fmt.Errorf("ForwardStranded: %w", err)
	}
	if err := enqueueGroups(ctx, tx, client, groups, priority); err != nil {
		return 0, fmt.Errorf("ForwardStranded: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("ForwardStranded: commit: %w", err)
	}
	return len(deleted.Jobs), nil
}
