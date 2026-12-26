package enrichwork

import (
	"context"
	"errors"
	"fmt"
	"sort"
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

// Forwarded is one ForwardStranded run: the jobs it moved into the pending
// table, and the stranded jobs it left on River because their shard was full.
type Forwarded struct {
	Forwarded int
	Left      int
}

// strandedBatch is one shard's stranded jobs at one priority.
type strandedBatch struct {
	shard    int16
	priority int
}

// ForwardStranded admits the legacy per-finding jobs of kind that have been
// available for longer than staleFor, each at its own priority. River fetches
// by priority, so a per-finding job queued below the batch wakeups is never
// fetched and never reaches Forward.
//
// It admits shard by shard: each shard's jobs at one priority are deleted in
// the transaction that admits their findings, so a full shard leaves only its
// own jobs on River and never blocks another shard's. A shard found full is
// not tried again in this run. Nothing is dropped, and a second run finds only
// what is still stranded. findingID decodes a job's arguments.
func (r *Repo) ForwardStranded(ctx context.Context, client *river.Client[pgx.Tx], kind string, staleFor time.Duration, findingID func(encodedArgs []byte) (string, error)) (Forwarded, error) {
	before := time.Now().Add(-staleFor)
	var out Forwarded
	// full is keyed by shard and whether the work is routine: routine work has
	// the lower limit (shardLimits), so a shard full for it may still admit
	// the default priority.
	full := map[[2]int]bool{}
	var after int64
	for {
		page, err := client.JobList(ctx, river.NewJobListParams().
			Kinds(kind).States(rivertype.JobStateAvailable).
			Where("scheduled_at < @before AND id > @after", river.NamedArgs{"before": before, "after": after}).
			OrderBy(river.JobListOrderByID, river.SortOrderAsc).
			First(PageRows))
		if err != nil {
			return out, fmt.Errorf("ForwardStranded: list: %w", err)
		}
		if len(page.Jobs) == 0 {
			return out, nil
		}
		after = page.Jobs[len(page.Jobs)-1].ID
		batches := map[strandedBatch][]int64{}
		for _, job := range page.Jobs {
			id, err := findingID(job.EncodedArgs)
			if err != nil {
				return out, fmt.Errorf("ForwardStranded: job %d: %w", job.ID, err)
			}
			if id == "" {
				return out, fmt.Errorf("ForwardStranded: job %d: empty finding ID", job.ID)
			}
			key := strandedBatch{shard: shardFor(id), priority: job.Priority}
			batches[key] = append(batches[key], job.ID)
		}
		keys := make([]strandedBatch, 0, len(batches))
		for key := range batches {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].shard != keys[j].shard {
				return keys[i].shard < keys[j].shard
			}
			return keys[i].priority < keys[j].priority
		})
		for _, key := range keys {
			jobs := batches[key]
			class := [2]int{int(key.shard), min(key.priority, 2)}
			if full[class] {
				out.Left += len(jobs)
				continue
			}
			n, err := r.forwardShard(ctx, client, kind, key.priority, jobs, findingID)
			if errors.Is(err, ErrFull) {
				full[class] = true
				out.Left += len(jobs)
				continue
			}
			if err != nil {
				return out, err
			}
			out.Forwarded += n
		}
		if len(page.Jobs) < PageRows {
			return out, nil
		}
	}
}

// forwardShard deletes the listed jobs that are still available and admits
// their findings, all in one shard at one priority, in one transaction. A job
// River fetched meanwhile is not deleted, and its own Forward admits it.
func (r *Repo) forwardShard(ctx context.Context, client *river.Client[pgx.Tx], kind string, priority int, jobIDs []int64, findingID func([]byte) (string, error)) (int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("ForwardStranded: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	deleted, err := client.JobDeleteManyTx(ctx, tx, river.NewJobDeleteManyParams().
		IDs(jobIDs...).Kinds(kind).States(rivertype.JobStateAvailable).First(len(jobIDs)))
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
