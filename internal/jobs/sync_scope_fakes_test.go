package jobs

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// memScopeRuns is scopeRunStore in memory, with scopeRunRepo's semantics;
// scopeStoreContract holds the two to the same behaviour.
type memScopeRuns struct {
	mu    sync.Mutex
	runs  map[int64]*scopeRun
	units map[int64][]*memUnit
}

type memUnit struct {
	scopeUnit
	token string
	part  []byte
}

func newMemScopeRuns() *memScopeRuns {
	return &memScopeRuns{runs: map[int64]*scopeRun{}, units: map[int64][]*memUnit{}}
}

func (m *memScopeRuns) OpenRun(_ context.Context, connectorID string) (*scopeRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.runs {
		if r.ConnectorID == connectorID {
			out := *r
			return &out, nil
		}
	}
	return nil, nil
}

func (m *memScopeRuns) Run(_ context.Context, runID int64) (*scopeRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.runs[runID]; ok {
		out := *r
		return &out, nil
	}
	return nil, nil
}

func (m *memScopeRuns) StartRun(ctx context.Context, run scopeRun, units [][]string, jobs scopeJobs) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.runs {
		if r.ConnectorID == run.ConnectorID {
			return fmt.Errorf("StartRun: connector %s already has a run", run.ConnectorID)
		}
	}
	r := run
	m.runs[run.ID] = &r
	for i, s := range units {
		m.units[run.ID] = append(m.units[run.ID], &memUnit{scopeUnit: scopeUnit{Position: i, Scopes: s, State: unitPending}})
	}
	return m.queueLocked(ctx, jobs, run, run.FanOut)
}

func (m *memScopeRuns) queueLocked(ctx context.Context, jobs scopeJobs, run scopeRun, n int) error {
	var params []river.InsertManyParams
	var queued []*memUnit
	for _, u := range m.units[run.ID] {
		if len(queued) == n {
			break
		}
		if u.State == unitPending {
			queued = append(queued, u)
			params = append(params, river.InsertManyParams{Args: SyncScopeArgs{RunID: run.ID, Position: u.Position, ConnectorID: run.ConnectorID}})
		}
	}
	if len(params) == 0 {
		return nil
	}
	res, err := jobs.InsertManyTx(ctx, nil, params)
	if err != nil {
		return err
	}
	for i, u := range queued {
		u.State, u.JobID = unitQueued, res[i].Job.ID
	}
	return nil
}

func (m *memScopeRuns) Units(_ context.Context, runID int64) ([]scopeUnit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []scopeUnit
	for _, u := range m.units[runID] {
		out = append(out, u.scopeUnit)
	}
	return out, nil
}

func (m *memScopeRuns) Parts(_ context.Context, runID int64) (map[int][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[int][]byte{}
	for _, u := range m.units[runID] {
		if u.State == unitDone && u.part != nil {
			out[u.Position] = u.part
		}
	}
	return out, nil
}

func (m *memScopeRuns) unit(runID int64, pos int) *memUnit {
	for _, u := range m.units[runID] {
		if u.Position == pos {
			return u
		}
	}
	return nil
}

func (m *memScopeRuns) Lease(_ context.Context, runID int64, pos int, token string, until, now time.Time) ([]string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.unit(runID, pos)
	if u == nil || (u.State != unitQueued && u.State != unitRunning) || (!u.LeaseUntil.IsZero() && !u.LeaseUntil.Before(now)) {
		return nil, false, nil
	}
	u.State, u.token, u.LeaseUntil = unitRunning, token, until
	return u.Scopes, true, nil
}

func (m *memScopeRuns) Release(_ context.Context, runID int64, pos int, token, failure string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u := m.unit(runID, pos); u != nil && u.token == token && u.State == unitRunning {
		u.LeaseUntil = time.Time{}
		if failure != "" {
			u.Error = failure
		}
	}
	return nil
}

func (m *memScopeRuns) Finish(ctx context.Context, runID int64, pos int, token string, out unitOutcome, jobs scopeJobs) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run, ok := m.runs[runID]
	if !ok {
		return false, nil
	}
	u := m.unit(runID, pos)
	if u == nil || u.token != token || u.State != unitRunning {
		return false, nil
	}
	u.State, u.Error, u.LeaseUntil = out.State, out.Error, time.Time{}
	if out.State == unitDone {
		u.part = out.Part
	}
	return true, m.advanceLocked(ctx, jobs, *run)
}

func (m *memScopeRuns) advanceLocked(ctx context.Context, jobs scopeJobs, run scopeRun) error {
	active, pending := 0, 0
	for _, u := range m.units[run.ID] {
		switch u.State {
		case unitQueued, unitRunning:
			active++
		case unitPending:
			pending++
		}
	}
	if pending > 0 {
		return m.queueLocked(ctx, jobs, run, run.FanOut-active)
	}
	if active == 0 {
		return wakeCoordinator(ctx, nil, jobs, run.ID)
	}
	return nil
}

func (m *memScopeRuns) FailUnits(ctx context.Context, run scopeRun, failed map[int]string, _ time.Time, jobs scopeJobs) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for pos, reason := range failed {
		if u := m.unit(run.ID, pos); u != nil && (u.State == unitQueued || u.State == unitRunning) {
			u.State, u.Error, u.LeaseUntil = unitFailed, reason, time.Time{}
		}
	}
	return m.advanceLocked(ctx, jobs, run)
}

func (m *memScopeRuns) CloseRun(_ context.Context, runID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.runs, runID)
	delete(m.units, runID)
	return nil
}

// fakeScopeJobs is River for a split run: it numbers inserted jobs, records
// wakes and cancels, and reports each job's state from states.
type fakeScopeJobs struct {
	mu        sync.Mutex
	next      int64
	inserted  []SyncScopeArgs
	woken     []int64
	cancelled []int64
	states    map[int64]rivertype.JobState
}

func newFakeScopeJobs() *fakeScopeJobs {
	return &fakeScopeJobs{next: 1000, states: map[int64]rivertype.JobState{}}
}

func (f *fakeScopeJobs) InsertManyTx(_ context.Context, _ pgx.Tx, params []river.InsertManyParams) ([]*rivertype.JobInsertResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*rivertype.JobInsertResult, len(params))
	for i, p := range params {
		f.next++
		f.inserted = append(f.inserted, p.Args.(SyncScopeArgs))
		f.states[f.next] = rivertype.JobStateAvailable
		out[i] = &rivertype.JobInsertResult{Job: &rivertype.JobRow{ID: f.next}}
	}
	return out, nil
}

func (f *fakeScopeJobs) JobRetryTx(_ context.Context, _ pgx.Tx, id int64) (*rivertype.JobRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.woken = append(f.woken, id)
	return &rivertype.JobRow{ID: id}, nil
}

func (f *fakeScopeJobs) JobGet(_ context.Context, id int64) (*rivertype.JobRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.states[id]
	if !ok {
		return nil, river.ErrNotFound
	}
	return &rivertype.JobRow{ID: id, State: st}, nil
}

func (f *fakeScopeJobs) JobCancel(_ context.Context, id int64) (*rivertype.JobRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancelled = append(f.cancelled, id)
	return &rivertype.JobRow{ID: id}, nil
}

// scopeStoreContract is what the split run machinery relies on from its
// store: bounded fan-out, one lease holder, takeover after a lease runs out,
// a stale holder recording nothing, the last unit waking the coordinator.
func scopeStoreContract(t *testing.T, store scopeRunStore, connectorID string, runID int64) {
	ctx := t.Context()
	jobs := newFakeScopeJobs()
	jobs.states[runID] = rivertype.JobStateScheduled // the coordinator, snoozed
	now := time.Now().Truncate(time.Microsecond)
	run := scopeRun{ID: runID, ConnectorID: connectorID, StartedAt: now, Deadline: now.Add(time.Hour), FanOut: 2}
	require.NoError(t, store.StartRun(ctx, run, [][]string{{"a"}, {"b"}, {"c"}}, jobs))
	t.Cleanup(func() { _ = store.CloseRun(context.WithoutCancel(ctx), runID) })
	require.Error(t, store.StartRun(ctx, scopeRun{ID: runID + 1, ConnectorID: connectorID, StartedAt: now, Deadline: now, FanOut: 1}, nil, jobs),
		"a connector has at most one run in flight")

	open, err := store.OpenRun(ctx, connectorID)
	require.NoError(t, err)
	require.NotNil(t, open)
	assert.Equal(t, runID, open.ID)
	require.Len(t, jobs.inserted, 2, "only the fan-out's worth of units is queued")

	scopes, ok, err := store.Lease(ctx, runID, 0, "t1", now.Add(time.Minute), now)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, []string{"a"}, scopes)
	_, ok, err = store.Lease(ctx, runID, 0, "t2", now.Add(time.Minute), now)
	require.NoError(t, err)
	assert.False(t, ok, "a live lease is not taken over")
	_, ok, err = store.Lease(ctx, runID, 2, "t3", now.Add(time.Minute), now)
	require.NoError(t, err)
	assert.False(t, ok, "a pending unit has no job yet and cannot be leased")

	// The holder dies; once its lease runs out a rescued attempt takes over.
	later := now.Add(2 * time.Minute)
	_, ok, err = store.Lease(ctx, runID, 0, "t2", later.Add(time.Minute), later)
	require.NoError(t, err)
	require.True(t, ok, "an expired lease is taken over")
	recorded, err := store.Finish(ctx, runID, 0, "t1", unitOutcome{State: unitDone, Part: []byte("stale"), At: later}, jobs)
	require.NoError(t, err)
	assert.False(t, recorded, "the dead holder's late result is not recorded")
	recorded, err = store.Finish(ctx, runID, 0, "t2", unitOutcome{State: unitDone, Part: []byte("fresh"), At: later}, jobs)
	require.NoError(t, err)
	assert.True(t, recorded)
	require.Len(t, jobs.inserted, 3, "a finished unit queues the next pending one")
	assert.Empty(t, jobs.woken, "the coordinator is not woken while units are still to report")

	_, ok, err = store.Lease(ctx, runID, 1, "t4", later.Add(time.Minute), later)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, store.Release(ctx, runID, 1, "t4", ""))
	_, ok, err = store.Lease(ctx, runID, 1, "t5", later.Add(time.Minute), later)
	require.NoError(t, err)
	require.True(t, ok, "a released lease is taken at once by the retry")
	_, err = store.Finish(ctx, runID, 1, "t5", unitOutcome{State: unitFailed, Error: "denied", At: later}, jobs)
	require.NoError(t, err)
	require.NoError(t, store.FailUnits(ctx, run, map[int]string{2: "its job ended without reporting"}, later, jobs))
	assert.Equal(t, []int64{runID}, jobs.woken, "the last unit to report wakes the coordinator")

	units, err := store.Units(ctx, runID)
	require.NoError(t, err)
	states := map[int]unitState{}
	for _, u := range units {
		states[u.Position] = u.State
	}
	assert.Equal(t, map[int]unitState{0: unitDone, 1: unitFailed, 2: unitFailed}, states)
	parts, err := store.Parts(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, map[int][]byte{0: []byte("fresh")}, parts, "only a reported unit has a part, and it is the live holder's")

	require.NoError(t, store.CloseRun(ctx, runID))
	open, err = store.OpenRun(ctx, connectorID)
	require.NoError(t, err)
	assert.Nil(t, open)
	recorded, err = store.Finish(ctx, runID, 2, "t9", unitOutcome{State: unitDone, At: later}, jobs)
	require.NoError(t, err)
	assert.False(t, recorded, "a unit of a closed run records nothing")
}

func TestScopeStoreContract_Memory(t *testing.T) {
	scopeStoreContract(t, newMemScopeRuns(), "conn-1", 77)
}

// fakeSplit is a ScopedCollector over scripted scopes: each scope yields one
// asset and a claim on its own listing; a scope in fail errors. join is the
// collector's Join, which a test may replace with a careless one.
type fakeSplit struct {
	scopes []string
	fail   map[string]error
	join   func(parts []collect.Part, unread []string) collect.Result
}

func (f fakeSplit) Collect(context.Context, map[string]string) (collect.Result, error) {
	return collect.Result{}, nil
}

func (f fakeSplit) PlanScopes(context.Context, map[string]string) ([][]string, error) {
	var units [][]string
	for _, s := range f.scopes {
		units = append(units, []string{s})
	}
	return units, nil
}

func (f fakeSplit) CollectScopes(_ context.Context, _ map[string]string, scopes []string) (collect.Part, error) {
	var res collect.Result
	for _, s := range scopes {
		if err := f.fail[s]; err != nil {
			return collect.Part{}, err
		}
		res.Assets = append(res.Assets, asset.Asset{ID: "asset-" + s, Type: "volume", Region: s})
		res.MarkCompleteFor("acct", s+"/ec2:volumes", []string{"volume"}, 1)
		res.ReadScopes = append(res.ReadScopes, s)
	}
	return collect.Part{Scopes: scopes, Result: res}, nil
}

func (f fakeSplit) Join(_ context.Context, _ map[string]string, parts []collect.Part, unread []string) (collect.Result, error) {
	if f.join != nil {
		return f.join(parts, unread), nil
	}
	res := collect.MergeParts(parts)
	if len(unread) > 0 {
		res.Partial, res.BudgetOnly = true, !res.Partial || res.BudgetOnly
		res.UnreadScopes = append(res.UnreadScopes, unread...)
	}
	return res, nil
}

// spoolUnit reads one unit with split and records it as a unit job would.
func spoolUnit(t *testing.T, store scopeRunStore, jobs scopeJobs, split fakeSplit, runID int64, pos int, now time.Time) {
	t.Helper()
	token := fmt.Sprintf("tok-%d", pos)
	scopes, ok, err := store.Lease(t.Context(), runID, pos, token, now.Add(time.Minute), now)
	require.NoError(t, err)
	require.True(t, ok)
	part, err := split.CollectScopes(t.Context(), nil, scopes)
	out := unitOutcome{State: unitDone, At: now}
	if err != nil {
		out = unitOutcome{State: unitFailed, Error: err.Error(), At: now}
	} else {
		out.Part, err = collect.EncodePart(part)
		require.NoError(t, err)
	}
	_, err = store.Finish(t.Context(), runID, pos, token, out, jobs)
	require.NoError(t, err)
}

// queuedPositions are the units whose jobs were inserted, in order.
func queuedPositions(jobs *fakeScopeJobs) []int {
	var out []int
	for _, a := range jobs.inserted {
		out = append(out, a.Position)
	}
	slices.Sort(out)
	return out
}
