package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

type fakeSignalGraph struct {
	gen uint64
	ok  bool
	// delta is what TakeSignalDelta returns for a since at or after deltaFrom.
	delta     []string
	deltaFrom uint64
	deltaOK   bool
	taken     []uint64
}

func (f *fakeSignalGraph) TakeSignalDelta(since uint64) ([]string, uint64, bool) {
	f.taken = append(f.taken, since)
	ok := f.deltaOK && since >= f.deltaFrom
	ids := f.delta
	f.delta, f.deltaFrom = nil, f.gen
	if !ok {
		return nil, f.gen, false
	}
	return ids, f.gen, true
}

func (f *fakeSignalGraph) IsExposedEdge(context.Context, string) (bool, error) { return false, nil }
func (f *fakeSignalGraph) PrivescBucket(context.Context, string) (string, error) {
	return "0", nil
}
func (f *fakeSignalGraph) SignalGeneration() (uint64, bool) { return f.gen, f.ok }

type plainGraph struct{}

func (plainGraph) IsExposedEdge(context.Context, string) (bool, error)   { return false, nil }
func (plainGraph) PrivescBucket(context.Context, string) (string, error) { return "0", nil }

func TestDriftSweepGate(t *testing.T) {
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	pass := func(g *driftSweepGate, at time.Time) {
		g.started(at)
		g.finished(at)
	}
	cases := []struct {
		name string
		run  func(g *driftSweepGate, graph *fakeSignalGraph, clock *time.Time)
		skip bool
	}{
		{"nothing has completed in this process", func(*driftSweepGate, *fakeSignalGraph, *time.Time) {}, false},
		{"a completed pass under the same signals", func(g *driftSweepGate, _ *fakeSignalGraph, _ *time.Time) {
			pass(g, start)
		}, true},
		{"the signals moved after the pass", func(g *driftSweepGate, graph *fakeSignalGraph, _ *time.Time) {
			pass(g, start)
			graph.gen++
		}, false},
		{"the signals moved during the pass", func(g *driftSweepGate, graph *fakeSignalGraph, _ *time.Time) {
			g.started(start)
			graph.gen++
			g.finished(start)
		}, false},
		{"the pass was started by an earlier process", func(g *driftSweepGate, _ *fakeSignalGraph, _ *time.Time) {
			g.finished(start)
		}, false},
		{"a different pass finished than the one that started", func(g *driftSweepGate, _ *fakeSignalGraph, _ *time.Time) {
			g.started(start)
			g.finished(start.Add(time.Minute))
		}, false},
		{"the pass met a finding it could not check", func(g *driftSweepGate, _ *fakeSignalGraph, _ *time.Time) {
			g.started(start)
			g.unchecked()
			g.finished(start)
		}, false},
		{"the graph was not ready when the pass started", func(g *driftSweepGate, graph *fakeSignalGraph, _ *time.Time) {
			graph.ok = false
			g.started(start)
			graph.ok = true
			g.finished(start)
		}, false},
		{"the graph is not ready now", func(g *driftSweepGate, graph *fakeSignalGraph, _ *time.Time) {
			pass(g, start)
			graph.ok = false
		}, false},
		{"just inside the safety interval", func(g *driftSweepGate, _ *fakeSignalGraph, clock *time.Time) {
			pass(g, start)
			*clock = start.Add(driftSweepSafetyInterval - time.Nanosecond)
		}, true},
		{"the safety interval has passed", func(g *driftSweepGate, _ *fakeSignalGraph, clock *time.Time) {
			pass(g, start)
			*clock = start.Add(driftSweepSafetyInterval)
		}, false},
		{"a later unclean pass does not erase the clean one", func(g *driftSweepGate, graph *fakeSignalGraph, _ *time.Time) {
			pass(g, start)
			g.started(start.Add(time.Minute))
			graph.gen++
			g.finished(start.Add(time.Minute))
			graph.gen--
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			graph := &fakeSignalGraph{gen: 4, ok: true}
			clock := start.Add(time.Minute)
			g := newDriftSweepGate(graph)
			g.now = func() time.Time { return clock }
			tc.run(g, graph, &clock)
			assert.Equal(t, tc.skip, g.redundant())
		})
	}
}

func TestDriftSweepGateRechecksOnlyAfterAPassItTrusts(t *testing.T) {
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	newGate := func() (*driftSweepGate, *fakeSignalGraph, *time.Time) {
		graph := &fakeSignalGraph{gen: 4, ok: true, deltaOK: true}
		clock := start.Add(time.Minute)
		g := newDriftSweepGate(graph)
		g.now = func() time.Time { return clock }
		return g, graph, &clock
	}
	t.Run("no completed pass in this process", func(t *testing.T) {
		g, graph, _ := newGate()
		_, _, ok := g.changedSince()
		assert.False(t, ok)
		assert.Empty(t, graph.taken, "nothing may be taken that a walk is not about to cover")
	})
	t.Run("the graph names what changed since the trusted pass", func(t *testing.T) {
		g, graph, _ := newGate()
		g.started(start)
		g.finished(start)
		graph.gen, graph.delta = 6, []string{"lb-1"}
		assert.False(t, g.redundant())
		ids, gen, ok := g.changedSince()
		assert.True(t, ok)
		assert.Equal(t, []string{"lb-1"}, ids)
		assert.Equal(t, uint64(4), graph.taken[len(graph.taken)-1], "the delta is asked for from the trusted generation")
		g.rechecked(gen)
		assert.True(t, g.redundant(), "the recheck brings the gate up to the graph's generation")
	})
	t.Run("a recheck that was not completed leaves the gate behind the graph", func(t *testing.T) {
		g, graph, _ := newGate()
		g.started(start)
		g.finished(start)
		graph.gen, graph.delta = 6, []string{"lb-1"}
		_, _, ok := g.changedSince()
		assert.True(t, ok)
		assert.False(t, g.redundant())
		_, _, ok = g.changedSince()
		assert.False(t, ok, "the taken delta is gone, so the next tick must walk")
	})
	t.Run("the graph cannot name what changed", func(t *testing.T) {
		g, graph, _ := newGate()
		g.started(start)
		g.finished(start)
		graph.gen, graph.deltaOK = 6, false
		_, _, ok := g.changedSince()
		assert.False(t, ok)
	})
	t.Run("a recheck does not extend the safety interval", func(t *testing.T) {
		g, graph, clock := newGate()
		g.started(start)
		g.finished(start)
		graph.gen = 6
		_, gen, ok := g.changedSince()
		assert.True(t, ok)
		g.rechecked(gen)
		*clock = start.Add(driftSweepSafetyInterval)
		assert.False(t, g.redundant())
		_, _, ok = g.changedSince()
		assert.False(t, ok, "past the interval only a walk will do")
	})
	t.Run("a walk discards changes it is about to cover", func(t *testing.T) {
		g, graph, _ := newGate()
		graph.delta = []string{"stale"}
		g.started(start)
		g.finished(start)
		graph.gen = 6
		ids, _, ok := g.changedSince()
		assert.True(t, ok)
		assert.Empty(t, ids)
	})
}

func TestDriftSweepGateNeedsAGraphThatReportsItsSignals(t *testing.T) {
	for _, graph := range []GraphContextProvider{nil, plainGraph{}} {
		g := newDriftSweepGate(graph)
		assert.Nil(t, g)
		g.started(time.Now())
		g.finished(time.Now())
		assert.False(t, g.redundant(), "without a generation the sweep always walks")
		_, _, ok := g.changedSince()
		assert.False(t, ok)
	}
}
