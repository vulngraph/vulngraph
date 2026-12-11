package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"
)

type fakeRuntimeAlerts struct {
	delivered  []string
	deliverErr error
	pending    []string
	pendingErr error
}

func (f *fakeRuntimeAlerts) Deliver(_ context.Context, id string) error {
	if f.deliverErr != nil {
		return f.deliverErr
	}
	f.delivered = append(f.delivered, id)
	return nil
}

func (f *fakeRuntimeAlerts) Undelivered(context.Context) ([]string, error) {
	return f.pending, f.pendingErr
}

type fakeAlertInserter struct{ ids []string }

func (f *fakeAlertInserter) insert(_ context.Context, ids []string) error {
	f.ids = append(f.ids, ids...)
	return nil
}

// A failed delivery fails the job, so River retries it; a delivery that went
// through completes it.
func TestRuntimeAlertWorker_RetriesAFailedDelivery(t *testing.T) {
	alerts := &fakeRuntimeAlerts{deliverErr: errors.New("every channel failed")}
	w := &RuntimeAlertWorker{alerts: alerts}
	job := &river.Job[RuntimeAlertArgs]{Args: RuntimeAlertArgs{FindingID: "rt-1"}}
	require.Error(t, w.Work(context.Background(), job))
	alerts.deliverErr = nil
	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, []string{"rt-1"}, alerts.delivered)

	require.Error(t, (&RuntimeAlertWorker{}).Work(context.Background(), job), "an unwired worker never completes a job it did not send")
}

// The sweep enqueues every unsent alert; an unread listing is an error, never
// an empty sweep.
func TestRuntimeAlertSweepWorker(t *testing.T) {
	ins := &fakeAlertInserter{}
	alerts := &fakeRuntimeAlerts{pending: []string{"rt-1", "rt-2"}}
	w := &RuntimeAlertSweepWorker{alerts: alerts, inserts: ins}
	require.NoError(t, w.Work(context.Background(), &river.Job[RuntimeAlertSweepArgs]{}))
	require.Equal(t, []string{"rt-1", "rt-2"}, ins.ids)

	alerts.pendingErr = errors.New("ch down")
	require.Error(t, w.Work(context.Background(), &river.Job[RuntimeAlertSweepArgs]{}))
	require.NoError(t, (&RuntimeAlertSweepWorker{}).Work(context.Background(), &river.Job[RuntimeAlertSweepArgs]{}))
}

// One job per finding id: the promotion's enqueue and the sweep's never queue
// the same alert twice.
func TestRuntimeAlertArgs_UniqueByFinding(t *testing.T) {
	opts := RuntimeAlertArgs{}.InsertOpts()
	require.True(t, opts.UniqueOpts.ByArgs)
	require.Equal(t, queueAlerts, opts.Queue)
	require.Len(t, runtimeAlertJobs([]string{"a", "b"}), 2)
}
