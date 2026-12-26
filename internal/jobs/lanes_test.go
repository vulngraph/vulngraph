package jobs

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"
	"unsafe"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rescueOnlyFor is the rescue-only set NewClient derives for deps.
func rescueOnlyFor(deps Deps) map[string]bool {
	workers := river.NewWorkers()
	registerRealWorkers(workers, nil, deps)
	return addRescueOnlyWorkers(workers)
}

// periodicKinds lists the kinds a periodic schedule enqueues, in order.
func periodicKinds(t *testing.T, periodics []*river.PeriodicJob) []string {
	t.Helper()
	out := make([]string, 0, len(periodics))
	for _, pj := range periodics {
		e := reflect.ValueOf(pj).Elem()
		ctor := *(*river.PeriodicJobConstructor)(unsafe.Pointer(e.FieldByName("constructorFunc").UnsafeAddr()))
		args, _ := ctor()
		out = append(out, args.Kind())
	}
	return out
}

// With GRAPH_LANES unset, the worker client consumes exactly the queues and
// carries exactly the periodic schedule and leader setting it did before lanes
// existed. Compose, the Helm chart and ECS all leave it unset, so this is what
// keeps their topology unchanged.
func TestUnsetLanesKeepTodaysClient(t *testing.T) {
	for name, deps := range map[string]Deps{
		"fully wired":                   fullyWiredDeps(false),
		"fully wired, scanner separate": fullyWiredDeps(true),
		"nothing optional wired":        {},
	} {
		for _, setting := range []string{"", "  ", "all", "ALL", "sync,all"} {
			t.Run(name+"/"+setting, func(t *testing.T) {
				lanes, err := ParseLanes(setting)
				require.NoError(t, err)
				rescueOnly := rescueOnlyFor(deps)
				cfg := fullConfig()

				got, err := lanes.clientConfig(rescueOnly, cfg)
				require.NoError(t, err)
				assert.Equal(t, consumedQueues(rescueOnly), got.queues)
				assert.False(t, got.leaderElectionDisabled)
				assert.Equal(t, periodicKinds(t, buildPeriodicJobs(cfg)), periodicKinds(t, got.periodic))
				assert.True(t, lanes.Electable())
				assert.Equal(t, slices.Sorted(maps.Keys(queueWorkerCounts)), lanes.Queues())
			})
		}
	}
	// The zero value Deps.Lanes is what worker.go passes when GRAPH_LANES is unset.
	assert.Equal(t, Lanes{}, func() Lanes { l, _ := ParseLanes(""); return l }())
}

// Each preset consumes exactly its queues on a fully wired worker, and the
// presets together cover every queue once: a split topology strands nothing.
func TestEachPresetConsumesExactlyItsQueues(t *testing.T) {
	want := map[string][]string{
		"engine":  {queueGraph},
		"sync":    {queueSync},
		"enrich":  {queueEnrich},
		"respond": {queueRespond},
		// Pinned on purpose: a new queue lands in control unless a preset claims
		// it, and that choice should show up in this diff.
		"control": {
			queueAdjudicate, queueAlerts, queueClaims, queueContentScan, queueCorrelate, queueCost,
			queueDangling, queueDiskScan, queueDrift, queueFeeds, queueMaintain, queueReenrich, queueRollup, queueTruths,
		},
	}
	rescueOnly := rescueOnlyFor(fullyWiredDeps(false))
	covered := map[string]int{}
	for preset, queues := range want {
		t.Run(preset, func(t *testing.T) {
			lanes, err := ParseLanes(preset)
			require.NoError(t, err)
			got, err := lanes.clientConfig(rescueOnly, fullConfig())
			require.NoError(t, err)
			assert.ElementsMatch(t, queues, slices.Collect(maps.Keys(got.queues)))
			assert.ElementsMatch(t, queues, lanes.Queues())
			for q := range got.queues {
				assert.Equal(t, queueConfig(q), got.queues[q], "a lane keeps its queueWorkerCounts concurrency")
			}
		})
		for _, q := range queues {
			covered[q]++
		}
	}
	for q := range queueWorkerCounts {
		assert.Equalf(t, 1, covered[q], "queue %q must belong to exactly one preset", q)
	}
}

// Under every GRAPH_LANES preset, each kind routed to a queue the process
// consumes has a real worker there. River fetches by queue alone, so a kind
// left to its rescue-only stub would be fetched and handed back by a process
// that can never run it.
func TestEveryPresetWorksEveryKindOnItsLanes(t *testing.T) {
	for _, setting := range []string{"", laneAll, lanePresetControl, "engine", "sync", "enrich", "respond"} {
		for name, scanDisabled := range map[string]bool{"scanner separate": true, "all-in-one": false} {
			t.Run(setting+"/"+name, func(t *testing.T) {
				workers := river.NewWorkers()
				registerRealWorkers(workers, nil, fullyWiredDeps(scanDisabled))
				real := registeredKinds(workers)
				lanes, err := ParseLanes(setting)
				require.NoError(t, err)
				got, err := lanes.clientConfig(addRescueOnlyWorkers(workers), fullConfig())
				require.NoError(t, err)
				for kind, queue := range queueOfKind() {
					if _, consumed := got.queues[queue]; consumed {
						assert.Truef(t, real[kind], "GRAPH_LANES=%q consumes %q, which carries %q, with no real worker for it", setting, queue, kind)
					}
				}
			})
		}
	}
}

// Only a process holding every control lane may lead River. Every other one
// disables leader election and carries no periodic jobs, which River requires
// and which keeps one schedule in the deployment.
func TestOnlyControlProcessesLeadAndRunPeriodics(t *testing.T) {
	rescueOnly := rescueOnlyFor(fullyWiredDeps(false))
	for setting, electable := range map[string]bool{
		"control":                    true,
		"control,engine":             true,
		"Sync, CONTROL":              true,
		"engine":                     false,
		"sync":                       false,
		"enrich":                     false,
		"respond":                    false,
		"sync,enrich,respond,engine": false,
		"correlate":                  false,
		"correlate,maintain,feeds":   false,
	} {
		t.Run(setting, func(t *testing.T) {
			lanes, err := ParseLanes(setting)
			require.NoError(t, err)
			require.Equal(t, electable, lanes.Electable())
			got, err := lanes.clientConfig(rescueOnly, fullConfig())
			require.NoError(t, err)
			if electable {
				assert.False(t, got.leaderElectionDisabled)
				assert.Equal(t, periodicKinds(t, buildPeriodicJobs(fullConfig())), periodicKinds(t, got.periodic))
				return
			}
			assert.True(t, got.leaderElectionDisabled)
			assert.Empty(t, got.periodic, "a client that cannot lead must carry no periodic jobs")
		})
	}
}

// A comma list may mix presets and queue names, in any case and spacing.
func TestLaneListsCombine(t *testing.T) {
	lanes, err := ParseLanes(" Sync , ENRICH,graph,, ")
	require.NoError(t, err)
	assert.Equal(t, []string{queueEnrich, queueGraph, queueSync}, lanes.Queues())
	assert.Equal(t, "Sync , ENRICH,graph,,", lanes.Setting())
	assert.False(t, lanes.Electable())
}

func TestInvalidLanesAreRefused(t *testing.T) {
	for _, setting := range []string{"bogus", "sync,bogus", ",", " , ", "all-lanes", "default", "scan"} {
		t.Run(setting, func(t *testing.T) {
			_, err := ParseLanes(setting)
			require.ErrorIs(t, err, ErrInvalidLanes)
		})
	}
	_, err := ParseLanes("sync,bogus")
	assert.ErrorContains(t, err, `unknown lane "bogus"`)
}

// A lane this process has no worker for leaves it nothing to consume: refused,
// rather than a client that starts and silently does nothing.
func TestLanesWithNoRegisteredWorkerAreRefused(t *testing.T) {
	lanes, err := ParseLanes("drift")
	require.NoError(t, err)
	_, err = lanes.clientConfig(rescueOnlyFor(Deps{}), PeriodicConfig{})
	require.ErrorIs(t, err, ErrInvalidLanes)

	got, err := lanes.clientConfig(rescueOnlyFor(fullyWiredDeps(false)), PeriodicConfig{})
	require.NoError(t, err)
	assert.Equal(t, []string{queueDrift}, slices.Collect(maps.Keys(got.queues)))
}

// laneFilter never edits the registry's own rescue-only set.
func TestLaneFilterLeavesRescueOnlyUntouched(t *testing.T) {
	rescueOnly := rescueOnlyFor(fullyWiredDeps(false))
	before := maps.Clone(rescueOnly)
	lanes, err := ParseLanes("sync")
	require.NoError(t, err)
	filtered := lanes.laneFilter(rescueOnly)
	assert.Equal(t, before, rescueOnly)
	assert.True(t, filtered[EnrichArgs{}.Kind()])
	assert.False(t, filtered[SyncConnectorArgs{}.Kind()])
}

type leaderRow struct {
	present bool
	err     error
}

func (r leaderRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*dest[0].(*bool) = r.present
	return nil
}

type fakeLeaderReader struct {
	rows  []leaderRow
	calls int
}

func (f *fakeLeaderReader) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	f.calls++
	if sql != riverLeaderPresent {
		return leaderRow{err: errors.New("unexpected query")}
	}
	row := f.rows[min(f.calls, len(f.rows))-1]
	return row
}

func TestWaitForRiverLeader(t *testing.T) {
	syncLanes, err := ParseLanes("sync")
	require.NoError(t, err)
	ctx := context.Background()

	t.Run("an electable process does not wait", func(t *testing.T) {
		db := &fakeLeaderReader{}
		require.NoError(t, waitForRiverLeader(ctx, db, Lanes{}, time.Minute, time.Millisecond))
		require.Zero(t, db.calls)
	})
	t.Run("a leader elsewhere lets it start", func(t *testing.T) {
		db := &fakeLeaderReader{rows: []leaderRow{{present: false}, {present: true}}}
		require.NoError(t, waitForRiverLeader(ctx, db, syncLanes, time.Minute, time.Millisecond))
		require.Equal(t, 2, db.calls)
	})
	t.Run("no leader anywhere is refused", func(t *testing.T) {
		db := &fakeLeaderReader{rows: []leaderRow{{present: false}}}
		err := waitForRiverLeader(ctx, db, syncLanes, 5*time.Millisecond, time.Millisecond)
		require.ErrorContains(t, err, "control")
		require.ErrorContains(t, err, `GRAPH_LANES="sync"`)
	})
	t.Run("an unreadable leader table is an error, not a leader", func(t *testing.T) {
		db := &fakeLeaderReader{rows: []leaderRow{{err: errors.New("relation does not exist")}}}
		require.Error(t, waitForRiverLeader(ctx, db, syncLanes, time.Minute, time.Millisecond))
	})
}

// NewClient builds a client River accepts for every role: River rejects
// periodic jobs on a client with leader election disabled, so this is where a
// wiring slip would show. The pool is lazy and never dialled.
func TestNewClientAcceptsEveryRole(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://placeholder:placeholder@127.0.0.1:1/placeholder")
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	for _, setting := range []string{"", "all", "control", "engine", "sync", "enrich", "respond", "control,engine"} {
		t.Run(setting, func(t *testing.T) {
			lanes, err := ParseLanes(setting)
			require.NoError(t, err)
			_, err = NewClient(pool, Deps{Lanes: lanes})
			require.NoError(t, err)
		})
	}
	lanes, err := ParseLanes("drift")
	require.NoError(t, err)
	_, err = NewClient(pool, Deps{Lanes: lanes})
	require.ErrorIs(t, err, ErrInvalidLanes)
}
