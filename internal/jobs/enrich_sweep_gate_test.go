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

func TestDriftSweepGateNeedsAGraphThatReportsItsSignals(t *testing.T) {
	for _, graph := range []GraphContextProvider{nil, plainGraph{}} {
		g := newDriftSweepGate(graph)
		assert.Nil(t, g)
		g.started(time.Now())
		g.finished(time.Now())
		assert.False(t, g.redundant(), "without a generation the sweep always walks")
	}
}
