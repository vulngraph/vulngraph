package jobs

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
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
	if _, err := e.client.Insert(ctx, SyncConnectorArgs{ConnectorID: connectorID}, nil); err != nil {
		return fmt.Errorf("EnqueueSync: %w", err)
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
func (e *Enqueuer) ScheduleChange(ctx context.Context, id string) (bool, error) {
	r, err := e.client.Insert(ctx, SyncConnectorArgs{ConnectorID: id}, nil)
	if err != nil {
		return false, fmt.Errorf("schedule connector change: %w", err)
	}
	return !r.UniqueSkippedAsDuplicate || r.Job.State == rivertype.JobStateAvailable || r.Job.State == rivertype.JobStateScheduled || r.Job.State == rivertype.JobStateRetryable, nil
}
