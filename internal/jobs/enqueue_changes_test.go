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
	"github.com/vulngraph/vulngraph/internal/obs"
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

func TestProbeChangedConnectors_OnlyAWrittenHealthyAccountAsksForASync(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	read := map[string]time.Time{"eu-west-1": now.Add(-time.Hour), "global services": now.Add(-time.Hour)}
	synced, failedAt := now.Add(-time.Hour), now.Add(-10*time.Minute)
	conn := func(id string, enabled bool) connector.Connector {
		return connector.Connector{ID: id, Type: connector.TypeAWS, Enabled: enabled, Config: map[string]string{"name": id}}
	}
	early, late := now.Add(-40*time.Minute), now.Add(-10*time.Minute)
	store := probeStore{
		conns: map[string]connector.Connector{
			"written": conn("written", true), "quiet": conn("quiet", true), "unread": conn("unread", true),
			"broken": conn("broken", true), "disabled": conn("disabled", false), "never-read": conn("never-read", true),
			"failing": conn("failing", true),
		},
		reads: map[string]map[string]time.Time{
			"written": read, "quiet": read, "unread": read, "broken": read, "disabled": read, "failing": read,
		},
	}
	written := aws.ChangeProbe{Changed: []aws.ScopeWrite{
		{Scope: "eu-west-1", EventName: "RunInstances", At: late},
		{Scope: "global services", EventName: "AttachRolePolicy", At: early},
	}}
	prober := fakeProber{
		"written":  written,
		"failing":  written,
		"quiet":    {Unread: map[string]string{}},
		"unread":   {Unread: map[string]string{"eu-west-1": "throttled by AWS (ThrottlingException)"}},
		"disabled": {Changed: []aws.ScopeWrite{{Scope: "eu-west-1", At: late}}},
	}
	var candidates []connector.Connector
	for _, id := range []string{"written", "quiet", "unread", "broken", "disabled", "never-read", "failing"} {
		c := connector.Connector{ID: id, LastSyncedAt: &synced, LastSuccessAt: &synced}
		if id == "failing" {
			c.LastSyncedAt = &failedAt
		}
		candidates = append(candidates, c)
	}
	got := probeChangedConnectors(t.Context(), store, prober, nil, candidates, now)
	require.Len(t, got, 1, "quiet, unread, unreadable, disabled, never-read and failing accounts keep their periodic schedule")
	require.Equal(t, "written", got[0].connector.ID)
	require.Equal(t, early, got[0].write.At, "the earliest write is the change the sync is measured from")
	require.Equal(t, []string{"eu-west-1", "global services"}, got[0].scopes)

	store.err = errors.New("decrypt failed")
	require.Empty(t, probeChangedConnectors(t.Context(), store, prober, nil, candidates, now))
}

func TestRotateCandidates_EachTickStartsElsewhere(t *testing.T) {
	cs := []connector.Connector{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	firsts := map[string]bool{}
	for i := range 3 {
		got := rotateCandidates(cs, start.Add(time.Duration(i)*enqueueCheckInterval))
		require.Len(t, got, 3)
		firsts[got[0].ID] = true
	}
	require.Len(t, firsts, 3, "over three ticks every account leads once")
	require.Equal(t, "a", cs[0].ID, "the caller's slice is not reordered")
}

type syncInserter struct {
	args   []river.JobArgs
	opts   []*river.InsertOpts
	state  rivertype.JobState
	recent int
}

func (r *syncInserter) Insert(_ context.Context, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	r.args = append(r.args, args)
	r.opts = append(r.opts, opts)
	if r.state != "" {
		return &rivertype.JobInsertResult{UniqueSkippedAsDuplicate: true, Job: &rivertype.JobRow{State: r.state}}, nil
	}
	return &rivertype.JobInsertResult{Job: &rivertype.JobRow{}}, nil
}

func (r *syncInserter) JobList(context.Context, *river.JobListParams) (*river.JobListResult, error) {
	return &river.JobListResult{Jobs: make([]*rivertype.JobRow, r.recent)}, nil
}

func TestScheduleChangeSync_HoldsTheFloorAndNeverDisplacesThePeriodicSync(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	write := aws.ScopeWrite{Scope: "eu-west-1", At: now.Add(-7 * time.Minute)}
	trigger := func(id string, last time.Time) changeTrigger {
		return changeTrigger{connector: connector.Connector{ID: id, LastSyncedAt: &last}, write: write, scopes: []string{"eu-west-1"}}
	}
	recent, old := now.Add(-5*time.Minute), now.Add(-2*time.Hour)

	client := &syncInserter{}
	require.NoError(t, scheduleChangeSync(t.Context(), client, nil, trigger("c1", recent), 2*time.Hour, now))
	require.NoError(t, scheduleChangeSync(t.Context(), client, nil, trigger("c2", old), 2*time.Hour, now))
	require.NoError(t, scheduleChangeSync(t.Context(), client, nil, trigger("c3", recent), 8*time.Minute, now))
	require.Equal(t, SyncConnectorArgs{ConnectorID: "c1", ChangedAt: write.At.UnixMilli(), ChangedScopes: []string{"eu-west-1"}, Trigger: syncTriggerCloudTrail}, client.args[0])
	require.Equal(t, recent.Add(changeSyncFloor), client.opts[0].ScheduledAt, "a busy account syncs at most once per floor")
	require.Nil(t, client.opts[1], "an account synced long ago syncs now")
	require.Equal(t, recent.Add(8*time.Minute), client.opts[2].ScheduledAt, "with SYNC_INTERVAL under the floor, the periodic due time wins")

	running := &syncInserter{state: rivertype.JobStateRunning}
	require.NoError(t, scheduleChangeSync(t.Context(), running, nil, trigger("c1", old), 2*time.Hour, now),
		"a running sync absorbs the request; the next probe asks again if the write postdates its read")

	spent := &syncInserter{recent: changeSyncBudget}
	require.NoError(t, scheduleChangeSync(t.Context(), spent, nil, trigger("c1", old), 2*time.Hour, now))
	require.Empty(t, spent.args, "an account past its hourly budget falls back to its periodic schedule")
}

func TestReadChangedScopes_UnknownIsNotMeasured(t *testing.T) {
	require.True(t, readChangedScopes([]string{"eu-west-1", "global services"}, []string{"global services", "us-east-1", "eu-west-1"}, []string{"us-west-2"}))
	require.False(t, readChangedScopes([]string{"eu-west-1", "global services"}, []string{"eu-west-1"}, nil), "a sync that missed a changed scope says nothing about it")
	require.False(t, readChangedScopes([]string{"eu-west-1"}, []string{"eu-west-1"}, []string{"eu-west-1"}),
		"a changed scope the deadline cut while it led is stamped read but was not read in full")
	require.False(t, readChangedScopes(nil, []string{"eu-west-1"}, nil), "a job without scopes cannot be measured")
}

// The change a probe asked a sync to read rides along with every finding the
// sync offers, through the change batch and its successors, so the scoring
// worker can measure from it.
func TestChangeOriginRidesWithOfferedFindings(t *testing.T) {
	run := changeRun{ID: 77, ConnectorID: "conn-a", Origin: obs.ChangeOriginSync, OriginMs: 1234}
	ctx := withChangeOrigin(t.Context(), run)
	require.Equal(t, run, changeOriginFrom(ctx))
	require.Zero(t, changeOriginFrom(withChangeOrigin(t.Context(), changeRun{ID: 77})), "no origin, nothing carried")

	queue := &originQueue{memoryChangeQueue: newMemoryChangeQueue(pendingCapacity)}
	repo := newChangeFindingRepo()
	offerObservedChanges(ctx, queue, finding.NewService(repo), finding.ObservedChanges{
		New: []finding.ObservedRef{{ID: "new-1", Source: "cspm"}},
	}, "batch")
	require.Equal(t, []int64{1234}, queue.origins)
	require.Equal(t, []int64{77}, queue.runs, "a new finding names the sync run")
	require.Equal(t, []string{"sync/conn-a"}, queue.kinds, "and its origin and connector")

	refs := make([]finding.ObservedRef, enrichChangesSlicePages*enrichwork.MaxRequestRows+1)
	for i := range refs {
		refs[i] = finding.ObservedRef{ID: fmt.Sprintf("changed-%06d", i), Source: "cspm"}
	}
	require.NoError(t, repo.RecordChanges(t.Context(), "wave", refs))
	queue = &originQueue{memoryChangeQueue: newMemoryChangeQueue(len(refs))}
	require.NoError(t, (&EnrichChangesWorker{changes: finding.NewService(repo)}).admitSlice(t.Context(),
		&river.Job[EnrichChangesArgs]{Args: EnrichChangesArgs{Batch: "wave", ChangedAt: 1234, RunID: 77, Origin: obs.ChangeOriginSync, ConnectorID: "conn-a"}}, queue))
	for i, origin := range queue.origins {
		require.Equal(t, int64(1234), origin)
		require.Equal(t, int64(77), queue.runs[i], "a changed finding names the sync run")
		require.Equal(t, "sync/conn-a", queue.kinds[i])
	}
	require.Equal(t, int64(1234), queue.successors[0].ChangedAt, "the successor keeps the origin")
	require.Equal(t, run, argsChange(queue.successors[0]), "and the run")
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
	runs    []int64
	kinds   []string
}

func (q *originQueue) Admit(ctx context.Context, inputs []enrichwork.Input) error {
	for _, input := range inputs {
		q.origins = append(q.origins, input.ChangedAt)
		q.runs = append(q.runs, input.RunID)
		q.kinds = append(q.kinds, input.Origin+"/"+input.ConnectorID)
	}
	return q.memoryChangeQueue.Admit(ctx, inputs)
}
