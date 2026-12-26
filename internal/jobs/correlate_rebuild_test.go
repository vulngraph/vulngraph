package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeEngineState struct {
	ready  bool
	nodes  int64
	readAt time.Time
}

func (f fakeEngineState) Ready() bool           { return f.ready }
func (f fakeEngineState) NodeCount() int64      { return f.nodes }
func (f fakeEngineState) SyncReadAt() time.Time { return f.readAt }

// countingRequester records the refresh requests a correlate makes.
type countingRequester struct{ full, partial int }

func (c *countingRequester) Request(context.Context) error        { c.full++; return nil }
func (c *countingRequester) RequestPartial(context.Context) error { c.partial++; return nil }

// A full sweep requests a full refresh; a partial correlate a partial one, so
// a sync's edges reach every engine without the next full sweep, debounced on
// the engine side. A tracked refresh queues its own worker_graph stage instead.
func TestCorrelateCompletionBumpsRefreshRequest(t *testing.T) {
	tests := []struct {
		name          string
		changed       []string
		refreshID     int64
		err           error
		full, partial int
	}{
		{"full sweep", nil, 0, nil, 1, 0},
		{"partial correlate", []string{"i-123"}, 0, nil, 0, 1},
		{"tracked partial queues its own stage", []string{"i-123"}, 7, nil, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &countingRequester{}
			w := &CorrelateWorker{correlate: &fakeCorrelator{err: tt.err}, refresh: req}
			job := correlateJob(time.Now(), tt.changed)
			job.Args.RefreshID = tt.refreshID
			// A tracked refresh queues its stage through the context's River
			// client, which a unit test has none of; only the request matters.
			_ = w.Work(t.Context(), job)
			require.Equal(t, tt.full, req.full)
			require.Equal(t, tt.partial, req.partial)
		})
	}
}

// A failed partial still requests a refresh: its stream closed incomplete, so
// any prefix it published moved the load-set marker.
func TestCorrelateWorker_FailedPartialRequestsEngineRefresh(t *testing.T) {
	req := &countingRequester{}
	w := &CorrelateWorker{correlate: &fakeCorrelator{err: errors.New("clickhouse unavailable")}, refresh: req}
	require.Error(t, w.Work(t.Context(), correlateJob(time.Now(), []string{"i-123"})))
	require.Equal(t, 1, req.partial)
	require.Zero(t, req.full)
}

// A failed full sweep still requests the graph sync: the graph is rebuilt only
// on request, and without one it would keep serving the last good sweep's
// "not reached" after that sweep has gone stale.
func TestCorrelateWorker_FailedFullSweepRequestsEngineRefresh(t *testing.T) {
	req := &countingRequester{}
	w := &CorrelateWorker{
		correlate: &fakeCorrelator{err: errors.New("staged rule can_assume: complete context bytes")},
		refresh:   req,
	}
	require.Error(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	require.Equal(t, 1, req.full)
}

// The request goes through this process's refresher when it holds the graph
// (waking its loop at once), straight to the counters when it does not, and
// nowhere without either.
func TestGraphRefreshRequestRouting(t *testing.T) {
	require.Nil(t, graphRefreshRequest(Deps{}))

	counter := &fakeRefreshCounter{}
	require.NoError(t, graphRefreshRequest(Deps{GraphRefresh: counter}).Request(t.Context()))
	require.NoError(t, graphRefreshRequest(Deps{GraphRefresh: counter}).RequestPartial(t.Context()))
	require.EqualValues(t, 1, counter.value())
	require.EqualValues(t, 1, counter.partials())

	local := &fakeRefreshCounter{}
	r := NewEngineRefresher(EngineSyncFn(func(context.Context) error { return nil }), fakeEngineState{ready: true, nodes: 1}, local, &fakeLoadSetMarker{}, local)
	require.NoError(t, graphRefreshRequest(Deps{EngineRefresh: r, GraphRefresh: counter}).Request(t.Context()))
	require.EqualValues(t, 1, local.value())
	require.EqualValues(t, 1, counter.value(), "a process holding the graph requests through its refresher")
	select {
	case <-r.wake:
	default:
		t.Fatal("an in-process request must wake the local loop, so rebuild latency is what it was")
	}
}
