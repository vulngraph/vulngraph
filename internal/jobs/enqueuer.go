package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// InsertClient builds a River client that can only insert jobs (no queues, no
// workers) — used by the HTTP server to trigger an on-demand sync.
func InsertClient(pool *pgxpool.Pool) (*river.Client[pgx.Tx], error) {
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{})
	if err != nil {
		return nil, fmt.Errorf("InsertClient: %w", err)
	}
	return client, nil
}

// Enqueuer inserts connector synchronization jobs from the HTTP service.
type Enqueuer struct{ client *river.Client[pgx.Tx] }

func NewEnqueuer(client *river.Client[pgx.Tx]) *Enqueuer { return &Enqueuer{client: client} }

// EnqueueSync inserts an immediate sync for one connector.
func (e *Enqueuer) EnqueueSync(ctx context.Context, connectorID string) error {
	if _, err := e.client.Insert(ctx, SyncConnectorArgs{ConnectorID: connectorID, Trigger: syncTriggerManual}, nil); err != nil {
		return fmt.Errorf("EnqueueSync: %w", err)
	}
	return nil
}

// RequeueDecide queues a fresh decision for f, as the enrich worker would,
// under the same respond queue depth guard: a finding page showing a plan
// decided under an older reasoning logic version asks for it to be re-decided.
// A full queue is an error, so the caller does not claim it was queued.
func (e *Enqueuer) RequeueDecide(ctx context.Context, f finding.Finding) error {
	depth, err := respondQueueDepth(ctx, e.client)
	if err != nil {
		return fmt.Errorf("RequeueDecide: %w", err)
	}
	if depth >= respondQueueMax {
		return fmt.Errorf("RequeueDecide: respond queue at capacity (%d)", respondQueueMax)
	}
	if _, err := e.client.Insert(ctx, DecideArgs{Finding: f}, nil); err != nil {
		return fmt.Errorf("RequeueDecide: %w", err)
	}
	return nil
}

// EnqueueOrgDiscovery inserts an immediate aws_org discovery. The job is a
// singleton, so a request while one is queued or running is a no-op.
func (e *Enqueuer) EnqueueOrgDiscovery(ctx context.Context) error {
	if _, err := e.client.Insert(ctx, DiscoverAWSOrgsArgs{}, nil); err != nil {
		return fmt.Errorf("EnqueueOrgDiscovery: %w", err)
	}
	return nil
}

// ScheduleChange acknowledges a notification only if a future sync will read
// the provider. Insert returns the state of the conflicting River row under
// its conflict lock. A running sync may already have passed the changed item.
// A notBefore in the future schedules the sync for then; a scheduled sync
// still covers every later notification, so they coalesce into it.
func (e *Enqueuer) ScheduleChange(ctx context.Context, id string, notBefore time.Time) (bool, error) {
	var opts *river.InsertOpts
	if notBefore.After(time.Now()) {
		opts = &river.InsertOpts{ScheduledAt: notBefore}
	}
	r, err := e.client.Insert(ctx, SyncConnectorArgs{ConnectorID: id, Trigger: syncTriggerWebhook}, opts)
	if err != nil {
		return false, fmt.Errorf("schedule connector change: %w", err)
	}
	return futureSyncCoversChange(r), nil
}

// River returns the conflicting row under its insert lock. Only work that
// still has a provider read ahead of it can cover a new notification.
func futureSyncCoversChange(r *rivertype.JobInsertResult) bool {
	if !r.UniqueSkippedAsDuplicate {
		return true
	}
	switch r.Job.State {
	case rivertype.JobStateAvailable, rivertype.JobStateScheduled, rivertype.JobStateRetryable:
		return true
	default:
		return false
	}
}
