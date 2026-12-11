package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Runtime alerts (ADR 103). Serve stores a promoted runtime event as an
// alert-only finding in ClickHouse, then enqueues a RuntimeAlertArgs job for it
// (a separate Insert: ClickHouse cannot join the transaction). The job sends
// the alert and records it, so a second run sends nothing. RuntimeAlertSweepArgs
// re-finds an alert whose enqueue was lost.

// runtimeAlertSweepInterval is how often the sweep looks for unsent alerts.
const runtimeAlertSweepInterval = 5 * time.Minute

// RuntimeAlertArgs sends one runtime alert. Unique by finding id, so the
// promotion's enqueue and the sweep's never queue it twice.
type RuntimeAlertArgs struct {
	FindingID string `json:"finding_id"`
}

func (RuntimeAlertArgs) Kind() string { return "runtime_alert" }

// InsertOpts: the alerts lane, so a page never waits behind a feed refresh or
// an enrichment backlog. Five attempts cover a channel outage of minutes; the
// sweep re-enqueues one that ran out within its window.
func (RuntimeAlertArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queueAlerts,
		MaxAttempts: 5,
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByState: uniqueStates},
	}
}

// RuntimeAlertSweepArgs re-enqueues the runtime alerts not yet sent.
type RuntimeAlertSweepArgs struct{}

func (RuntimeAlertSweepArgs) Kind() string { return "runtime_alert_sweep" }

func (RuntimeAlertSweepArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueAlerts, 2)
}

// RuntimeAlertSender sends runtime alerts. *runtimeevent.AlertDelivery
// implements it.
type RuntimeAlertSender interface {
	Deliver(ctx context.Context, findingID string) error
	Undelivered(ctx context.Context) ([]string, error)
}

// RuntimeAlertWorker sends one runtime alert. An error is retried by River.
type RuntimeAlertWorker struct {
	river.WorkerDefaults[RuntimeAlertArgs]
	alerts RuntimeAlertSender
}

func (w *RuntimeAlertWorker) Timeout(*river.Job[RuntimeAlertArgs]) time.Duration { return time.Minute }

func (w *RuntimeAlertWorker) Work(ctx context.Context, job *river.Job[RuntimeAlertArgs]) error {
	if w.alerts == nil {
		return fmt.Errorf("runtime_alert %s: no alert delivery wired", job.Args.FindingID)
	}
	if err := w.alerts.Deliver(ctx, job.Args.FindingID); err != nil {
		return fmt.Errorf("runtime_alert: %w", err)
	}
	return nil
}

// runtimeAlertInserter enqueues alert jobs; riverRuntimeAlertInserter uses the
// worker's own River client.
type runtimeAlertInserter interface {
	insert(ctx context.Context, findingIDs []string) error
}

type riverRuntimeAlertInserter struct{}

func (riverRuntimeAlertInserter) insert(ctx context.Context, findingIDs []string) error {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return fmt.Errorf("insert: %w", err)
	}
	if _, err := client.InsertMany(ctx, runtimeAlertJobs(findingIDs)); err != nil {
		return fmt.Errorf("insert: %w", err)
	}
	return nil
}

func runtimeAlertJobs(findingIDs []string) []river.InsertManyParams {
	out := make([]river.InsertManyParams, len(findingIDs))
	for i, id := range findingIDs {
		out[i] = river.InsertManyParams{Args: RuntimeAlertArgs{FindingID: id}}
	}
	return out
}

// RuntimeAlertSweepWorker enqueues a job for every runtime alert of the retry
// window that has none recorded as sent. Unique args make it a no-op for one
// already queued.
type RuntimeAlertSweepWorker struct {
	river.WorkerDefaults[RuntimeAlertSweepArgs]
	alerts  RuntimeAlertSender
	inserts runtimeAlertInserter
}

func (w *RuntimeAlertSweepWorker) Timeout(*river.Job[RuntimeAlertSweepArgs]) time.Duration {
	return 2 * time.Minute
}

func (w *RuntimeAlertSweepWorker) Work(ctx context.Context, _ *river.Job[RuntimeAlertSweepArgs]) error {
	if w.alerts == nil {
		return nil
	}
	ids, err := w.alerts.Undelivered(ctx)
	if err != nil {
		return fmt.Errorf("runtime_alert_sweep: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	if err := w.inserts.insert(ctx, ids); err != nil {
		return fmt.Errorf("runtime_alert_sweep: %w", err)
	}
	log.FromContext(ctx).Info().Int("alerts", len(ids)).Msg("runtime_alert_sweep: unsent runtime alerts enqueued")
	return nil
}

// EnqueueRuntimeAlerts inserts one job per new runtime alert.
func (e *Enqueuer) EnqueueRuntimeAlerts(ctx context.Context, findingIDs []string) error {
	if len(findingIDs) == 0 {
		return nil
	}
	if _, err := e.client.InsertMany(ctx, runtimeAlertJobs(findingIDs)); err != nil {
		return fmt.Errorf("EnqueueRuntimeAlerts: %w", err)
	}
	return nil
}
