package enrichwork

import (
	"context"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

type Repo struct{ pool *pgxpool.Pool }

func NewRepo(pool *pgxpool.Pool) *Repo { return &Repo{pool: pool} }

// Enqueue commits invalidations and their River wakeups together. A full shard
// rejects the entire request; callers must not advance an enumeration checkpoint
// on error. Only compact identifiers are retained, never hydrated findings.
func (r *Repo) Enqueue(ctx context.Context, client *river.Client[pgx.Tx], inputs []Input, priority int) error {
	groups, err := groupInputs(inputs, priority)
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("Enqueue: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	if err := enqueueGroups(ctx, tx, client, groups, priority); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("Enqueue: commit: %w", err)
	}
	return nil
}

func groupInputs(inputs []Input, priority int) (map[int16][]Input, error) {
	if len(inputs) > MaxRequestRows || priority < 1 || priority > 4 {
		return nil, fmt.Errorf("Enqueue: invalid request size or priority")
	}
	unique := make(map[string]Input, len(inputs))
	bytes := 0
	for _, input := range inputs {
		if input.ID == "" {
			return nil, fmt.Errorf("Enqueue: empty finding ID")
		}
		if len(input.ID) > 1024 {
			return nil, fmt.Errorf("Enqueue: finding ID exceeds 1024 bytes")
		}
		if input.ChangedAt < 0 || input.RunID < 0 {
			return nil, fmt.Errorf("Enqueue: negative change origin or run")
		}
		bytes += len(input.ID) + len(input.Source)
		if bytes > MaxRequestBytes {
			return nil, fmt.Errorf("Enqueue: identifier payload exceeds 1 MiB")
		}
		previous, exists := unique[input.ID]
		if exists && previous.Source != "" && input.Source != "" && input.Source != previous.Source {
			return nil, fmt.Errorf("Enqueue: conflicting sources for one finding ID")
		}
		if input.Source == "" {
			input.Source = previous.Source
		}
		if exists && preferChange(previous, input) {
			input = withChangeOf(input, previous)
		}
		unique[input.ID] = input
	}
	groups := make(map[int16][]Input)
	for _, input := range unique {
		shard := shardFor(input.ID)
		groups[shard] = append(groups[shard], input)
	}
	for _, batch := range groups {
		sort.Slice(batch, func(i, j int) bool { return batch[i].ID < batch[j].ID })
	}
	return groups, nil
}

// Page is the shard's next page on the change-driven lane.
func (r *Repo) Page(ctx context.Context, shard int16) ([]Pending, error) {
	return r.LanePage(ctx, shard, FreshLane)
}

// LanePage is the shard's next page on lane: only the rows admitted at that
// lane's priorities, most urgent first.
func (r *Repo) LanePage(ctx context.Context, shard int16, lane Lane) ([]Pending, error) {
	if shard < 0 || shard >= Shards {
		return nil, fmt.Errorf("Page: invalid shard")
	}
	lowest, highest := lane.priorities()
	rows, err := sqlcgen.New(r.pool).PendingEnrichmentPage(ctx, sqlcgen.PendingEnrichmentPageParams{
		Shard: shard, MinPriority: lowest, MaxPriority: highest, PageLimit: PageRows})
	if err != nil {
		return nil, fmt.Errorf("Page: %w", err)
	}
	out := make([]Pending, len(rows))
	for i, row := range rows {
		out[i] = Pending{Input: Input{
			ID: row.FindingID, Source: row.Source,
			ChangedAt: row.ChangeOriginMs, RunID: row.ChangeRunID, Origin: row.ChangeOrigin, ConnectorID: row.ChangeConnectorID,
		}, Revision: row.Revision}
	}
	return out, nil
}

// Ack never holds a transaction across scoring. An invalidation received after
// Page changes its revision and survives this conditional delete. At EOF the
// job completion shares the shard lock and commit with the delete, so a producer
// either wakes the still-running job or inserts its successor after completion.
// ClickHouse writes are outside this transaction: retries remain at least once.
// The job is done when its lane has nothing left in the shard; the other
// lane's rows there are its own job's.
func Ack[T BatchArgs](ctx context.Context, r *Repo, job *river.Job[T], page []Pending) (bool, error) {
	shard, lane := job.Args.batch()
	if len(page) > PageRows || shard < 0 || shard >= Shards {
		return false, fmt.Errorf("Ack: invalid page or shard")
	}
	ids, revisions := make([]string, len(page)), make([]int64, len(page))
	for i, row := range page {
		if row.ID == "" || shardFor(row.ID) != shard {
			return false, fmt.Errorf("Ack: mismatched finding")
		}
		ids[i], revisions[i] = row.ID, row.Revision
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("Ack: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	q := sqlcgen.New(tx)
	if _, err := q.LockEnrichmentShard(ctx, shard); err != nil {
		return false, fmt.Errorf("Ack: lock: %w", err)
	}
	deleted, err := q.AckPendingEnrichment(ctx, sqlcgen.AckPendingEnrichmentParams{Shard: shard, Ids: ids, Revisions: revisions})
	if err != nil {
		return false, fmt.Errorf("Ack: delete: %w", err)
	}
	bytes := 0
	for _, row := range deleted {
		bytes += len(row.FindingID) + len(row.Source)
	}
	if err := q.AdjustEnrichmentShard(ctx, sqlcgen.AdjustEnrichmentShardParams{Shard: shard, RowsDelta: -int32(len(deleted)), BytesDelta: -int32(bytes)}); err != nil {
		return false, fmt.Errorf("Ack: accounting: %w", err)
	}
	left, err := lanePriority(ctx, q, shard, lane)
	if err != nil {
		return false, fmt.Errorf("Ack: %w", err)
	}
	done := left == 0
	if done {
		if _, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job); err != nil {
			return false, fmt.Errorf("Ack: complete job: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("Ack: commit: %w", err)
	}
	return done, nil
}

// Wake restores execution after an exhausted job or process restart. Pending
// rows are never deleted on worker failure; uniqueness keeps live jobs intact.
func (r *Repo) Wake(ctx context.Context, client *river.Client[pgx.Tx]) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("Wake: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	q := sqlcgen.New(tx)
	shards, err := q.PendingEnrichmentShards(ctx)
	if err != nil {
		return fmt.Errorf("Wake: list: %w", err)
	}
	var params []river.InsertManyParams
	for _, shard := range shards {
		state, e := q.LockEnrichmentShard(ctx, shard)
		if e != nil {
			return fmt.Errorf("Wake: lock: %w", e)
		}
		if state.RowsPending == 0 {
			continue
		}
		for _, lane := range []Lane{FreshLane, RescoreLane} {
			priority, e := lanePriority(ctx, q, shard, lane)
			if e != nil {
				return fmt.Errorf("Wake: %w", e)
			}
			if priority > 0 {
				params = append(params, lane.wakeup(shard, int(priority)))
			}
		}
	}
	if err := ensureWakeups(ctx, tx, client, params); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("Wake: commit: %w", err)
	}
	return nil
}

// lanePriority is the most urgent priority lane has pending in shard, or 0
// when it has nothing there.
func lanePriority(ctx context.Context, q *sqlcgen.Queries, shard int16, lane Lane) (int16, error) {
	lowest, highest := lane.priorities()
	priority, err := q.PendingEnrichmentLanePriority(ctx, sqlcgen.PendingEnrichmentLanePriorityParams{
		Shard: shard, MinPriority: lowest, MaxPriority: highest})
	if err != nil {
		return 0, fmt.Errorf("lane priority: %w", err)
	}
	return priority, nil
}
