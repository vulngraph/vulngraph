package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

type probeStore struct {
	conns map[string]connector.Connector
	reads map[string]map[string]time.Time
	err   error
}

func (s probeStore) Get(_ context.Context, id string) (connector.Connector, error) {
	if s.err != nil {
		return connector.Connector{}, s.err
	}
	return s.conns[id], nil
}

func (s probeStore) ScopeReads(_ context.Context, id string) (map[string]time.Time, error) {
	return s.reads[id], nil
}

type fakeProber map[string]aws.ChangeProbe

func (p fakeProber) ProbeChanges(_ context.Context, cfg map[string]string, _ map[string]time.Time, _ time.Time) (aws.ChangeProbe, error) {
	probe, ok := p[cfg["name"]]
	if !ok {
		return aws.ChangeProbe{}, errors.New("credentials could not be obtained")
	}
	return probe, nil
}

func TestProbeChangedConnectors_OnlyAWrittenAccountAsksForASync(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	read := map[string]time.Time{"eu-west-1": now.Add(-time.Hour), "global services": now.Add(-time.Hour)}
	conn := func(id string, enabled bool) connector.Connector {
		return connector.Connector{ID: id, Type: connector.TypeAWS, Enabled: enabled, Config: map[string]string{"name": id}}
	}
	early, late := now.Add(-40*time.Minute), now.Add(-10*time.Minute)
	store := probeStore{
		conns: map[string]connector.Connector{
			"written": conn("written", true), "quiet": conn("quiet", true), "unread": conn("unread", true),
			"broken": conn("broken", true), "disabled": conn("disabled", false), "never-read": conn("never-read", true),
		},
		reads: map[string]map[string]time.Time{
			"written": read, "quiet": read, "unread": read, "broken": read, "disabled": read,
		},
	}
	prober := fakeProber{
		"written": {Changed: []aws.ScopeWrite{
			{Scope: "eu-west-1", EventName: "RunInstances", At: late},
			{Scope: "global services", EventName: "AttachRolePolicy", At: early},
		}},
		"quiet":    {Unread: map[string]string{}},
		"unread":   {Unread: map[string]string{"eu-west-1": "throttled by AWS (ThrottlingException)"}},
		"disabled": {Changed: []aws.ScopeWrite{{Scope: "eu-west-1", At: late}}},
	}
	var candidates []connector.Connector
	for _, id := range []string{"written", "quiet", "unread", "broken", "disabled", "never-read"} {
		candidates = append(candidates, connector.Connector{ID: id})
	}
	got := probeChangedConnectors(t.Context(), store, prober, nil, candidates, now)
	require.Len(t, got, 1, "quiet, unread, failed, disabled and never-read accounts keep their periodic schedule")
	require.Equal(t, "written", got[0].connector.ID)
	require.Equal(t, early, got[0].write.At, "the earliest write is the change the sync is measured from")

	store.err = errors.New("decrypt failed")
	require.Empty(t, probeChangedConnectors(t.Context(), store, prober, nil, candidates, now))
}

type syncInserter struct {
	args  []river.JobArgs
	opts  []*river.InsertOpts
	state rivertype.JobState
}

func (r *syncInserter) Insert(_ context.Context, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	r.args = append(r.args, args)
	r.opts = append(r.opts, opts)
	if r.state != "" {
		return &rivertype.JobInsertResult{UniqueSkippedAsDuplicate: true, Job: &rivertype.JobRow{State: r.state}}, nil
	}
	return &rivertype.JobInsertResult{Job: &rivertype.JobRow{}}, nil
}

func TestScheduleChangeSync_HoldsTheFloorAfterTheLastSync(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	write := aws.ScopeWrite{Scope: "eu-west-1", At: now.Add(-7 * time.Minute)}
	recent, old := now.Add(-5*time.Minute), now.Add(-2*time.Hour)

	client := &syncInserter{}
	require.NoError(t, scheduleChangeSync(t.Context(), client, changeTrigger{connector: connector.Connector{ID: "c1", LastSyncedAt: &recent}, write: write}, now))
	require.NoError(t, scheduleChangeSync(t.Context(), client, changeTrigger{connector: connector.Connector{ID: "c2", LastSyncedAt: &old}, write: write}, now))
	require.Equal(t, SyncConnectorArgs{ConnectorID: "c1", ChangedAt: write.At.UnixMilli()}, client.args[0])
	require.Equal(t, recent.Add(changeSyncFloor), client.opts[0].ScheduledAt, "a busy account syncs at most once per floor")
	require.Nil(t, client.opts[1], "an account synced long ago syncs now")

	running := &syncInserter{state: rivertype.JobStateRunning}
	require.NoError(t, scheduleChangeSync(t.Context(), running, changeTrigger{connector: connector.Connector{ID: "c1", LastSyncedAt: &old}, write: write}, now),
		"a running sync absorbs the request; the next probe asks again if the write postdates its read")
}

// The change a probe asked a sync to read rides along with every finding the
// sync offers, through the change batch and its successors, so the scoring
// worker can measure from it.
func TestChangeOriginRidesWithOfferedFindings(t *testing.T) {
	ctx := withChangeOrigin(t.Context(), 1234)
	require.Equal(t, int64(1234), changeOriginFrom(ctx))
	require.Zero(t, changeOriginFrom(withChangeOrigin(t.Context(), 0)), "no probe, no origin")

	queue := &originQueue{memoryChangeQueue: newMemoryChangeQueue(pendingCapacity)}
	repo := newChangeFindingRepo()
	offerObservedChanges(ctx, queue, finding.NewService(repo), finding.ObservedChanges{
		New: []finding.ObservedRef{{ID: "new-1", Source: "cspm"}},
	}, "batch")
	require.Equal(t, []int64{1234}, queue.origins)

	refs := make([]finding.ObservedRef, enrichChangesSlicePages*enrichwork.MaxRequestRows+1)
	for i := range refs {
		refs[i] = finding.ObservedRef{ID: fmt.Sprintf("changed-%06d", i), Source: "cspm"}
	}
	require.NoError(t, repo.RecordChanges(t.Context(), "wave", refs))
	queue = &originQueue{memoryChangeQueue: newMemoryChangeQueue(len(refs))}
	require.NoError(t, (&EnrichChangesWorker{changes: finding.NewService(repo)}).admitSlice(t.Context(),
		&river.Job[EnrichChangesArgs]{Args: EnrichChangesArgs{Batch: "wave", ChangedAt: 1234}}, queue))
	for _, origin := range queue.origins {
		require.Equal(t, int64(1234), origin)
	}
	require.Equal(t, int64(1234), queue.successors[0].ChangedAt, "the successor keeps the origin")
}

// A tick that runs out of time leaves the remaining accounts to the next tick
// rather than overrunning the sweep job.
func TestEachConnector_StopsStartingWhenTheTickEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ran := 0
	require.Equal(t, 3, eachConnector(ctx, 3, func(context.Context, int) { ran++ }))
	require.Zero(t, ran)
	require.Zero(t, eachConnector(t.Context(), 3, func(_ context.Context, i int) {
		if i == 1 {
			panic("probe bug")
		}
	}), "a panicking probe is recovered and the rest still run")
}

type originQueue struct {
	*memoryChangeQueue
	origins []int64
}

func (q *originQueue) Admit(ctx context.Context, inputs []enrichwork.Input) error {
	for _, input := range inputs {
		q.origins = append(q.origins, input.ChangedAt)
	}
	return q.memoryChangeQueue.Admit(ctx, inputs)
}
