package jobs

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

// reenrichQueue is where a round's findings go, and how deep the backlog they
// join already is.
type reenrichQueue interface {
	// depth is the backlog, probed at least ceiling+1 deep.
	depth(ctx context.Context, ceiling int) (int, error)
	// admit queues ids and returns how many leading ids it admitted.
	admit(ctx context.Context, ids []string, corpus bool) (int, error)
	// fresh is the change-driven backlog the pass yields to; known false when
	// this queue cannot measure it.
	fresh(ctx context.Context) (enrichwork.Backlog, bool, error)
}

// reenrichPending is the durable pending table batch-mode enrichment reads.
// *enrichwork.Repo implements it.
type reenrichPending interface {
	Enqueue(ctx context.Context, client *river.Client[pgx.Tx], inputs []enrichwork.Input, priority int) error
	Depth(ctx context.Context) (int, error)
	FreshBacklog(ctx context.Context) (enrichwork.Backlog, error)
}

// queue is the pending table when the enrichwork middleware runs, as in
// production, and River's per-finding enrich jobs otherwise. In batch mode a
// per-finding job below the batch wakeups' priority is never fetched, since
// River fetches by priority, so the pass must admit where the batch worker
// reads, and measure that backlog: the River enrich job count there includes
// jobs nothing will ever run. Nil without a River client (unit tests).
func (w *ReenrichWorker) queue(ctx context.Context) reenrichQueue {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if pending := w.pendingFrom(ctx); pending != nil {
		return pendingReenrichQueue{pending: pending, client: client}
	}
	if err != nil {
		return nil
	}
	return riverReenrichQueue{client: client}
}

func (w *ReenrichWorker) pendingFrom(ctx context.Context) reenrichPending {
	if w.pending != nil {
		return w.pending(ctx)
	}
	if repo := enrichwork.FromContext(ctx); repo != nil {
		return repo
	}
	return nil
}

// riverReenrichQueue inserts one River enrich job per finding.
type riverReenrichQueue struct{ client *river.Client[pgx.Tx] }

func (q riverReenrichQueue) depth(ctx context.Context, ceiling int) (int, error) {
	return enrichQueueDepth(ctx, q.client, ceiling)
}

// fresh is unmeasured: River's job count cannot tell change-driven work from
// routine work waiting, so a River-mode pass runs at its floor.
func (riverReenrichQueue) fresh(context.Context) (enrichwork.Backlog, bool, error) {
	return enrichwork.Backlog{}, false, nil
}

// admit is one bounded InsertMany, all or nothing.
func (q riverReenrichQueue) admit(ctx context.Context, ids []string, corpus bool) (int, error) {
	if _, err := q.client.InsertMany(ctx, reenrichInsertParams(ids, corpus)); err != nil {
		return 0, fmt.Errorf("riverReenrichQueue: %w", err)
	}
	return len(ids), nil
}

// pendingReenrichQueue admits findings to the pending table at the round's
// priority, as insertEnrichBatches does. A shard orders its rows by priority,
// so these wait behind fresh changes and drift in the same shard, and the
// routine shard limit keeps them out of the capacity reserved for fresh
// changes.
type pendingReenrichQueue struct {
	pending reenrichPending
	client  *river.Client[pgx.Tx]
}

func (q pendingReenrichQueue) depth(ctx context.Context, _ int) (int, error) {
	n, err := q.pending.Depth(ctx)
	if err != nil {
		return 0, fmt.Errorf("pendingReenrichQueue: %w", err)
	}
	return n, nil
}

func (q pendingReenrichQueue) fresh(ctx context.Context) (enrichwork.Backlog, bool, error) {
	b, err := q.pending.FreshBacklog(ctx)
	if err != nil {
		return enrichwork.Backlog{}, false, fmt.Errorf("pendingReenrichQueue: %w", err)
	}
	return b, true, nil
}

// admit commits prefixes of ids; a full shard stops it with the admitted
// prefix counted, so the round's cursor never passes a finding that did not
// land.
func (q pendingReenrichQueue) admit(ctx context.Context, ids []string, corpus bool) (int, error) {
	priority := reenrichPriorityFor(corpus)
	admitted := 0
	err := admitEnrichmentKeys(ctx, len(ids), func(i int) (enrichwork.Input, bool) {
		return enrichwork.Input{ID: ids[i]}, true
	}, func(end int, inputs []enrichwork.Input) error {
		if err := q.pending.Enqueue(ctx, q.client, inputs, priority); err != nil {
			return err
		}
		admitted = end
		return nil
	})
	if err != nil {
		return admitted, fmt.Errorf("pendingReenrichQueue: %w", err)
	}
	return admitted, nil
}
