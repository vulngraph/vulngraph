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

// A partial's rebuild is a full heavy phase, so it is requested only while the
// graph has nothing to serve.
func TestCorrelateWorker_PartialRequestsEngineRebuildOnlyWhenGraphIsEmpty(t *testing.T) {
	engine := EngineSyncFn(func(context.Context) error { return nil })
	tests := []struct {
		name      string
		engine    EngineSyncer
		state     EngineState
		refreshID int64
		want      int
	}{
		{"populated graph", engine, fakeEngineState{ready: true, nodes: 10}, 0, 0},
		{"empty graph", engine, fakeEngineState{ready: true, nodes: 0}, 0, 1},
		{"graph not ready", engine, fakeEngineState{ready: false, nodes: 10}, 0, 1},
		{"unknown state", engine, nil, 0, 1},
		{"graph disabled", nil, fakeEngineState{}, 0, 0},
		{"tracked refresh queues its own stage", engine, fakeEngineState{}, 7, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inserts := 0
			w := &CorrelateWorker{
				correlate: &fakeCorrelator{}, engine: tt.engine, engineState: tt.state,
				insertRebuild: func(context.Context) error { inserts++; return nil },
			}
			job := correlateJob(time.Now(), []string{"i-123"})
			job.Args.RefreshID = tt.refreshID
			// A tracked refresh queues its stage through the context's River
			// client, which a unit test has none of; only the direct insert matters.
			_ = w.Work(t.Context(), job)
			require.Equal(t, tt.want, inserts)
		})
	}
}

// A failed full sweep still requests the graph sync: the graph is rebuilt only
// on request, and without one it would keep serving the last good sweep's
// "not reached" after that sweep has gone stale.
func TestCorrelateWorker_FailedFullSweepRequestsEngineRebuild(t *testing.T) {
	inserts := 0
	w := &CorrelateWorker{
		correlate: &fakeCorrelator{err: errors.New("staged rule can_assume: complete context bytes")},
		engine:    EngineSyncFn(func(context.Context) error { return nil }),
		insertRebuild: func(context.Context) error {
			inserts++
			return nil
		},
	}
	require.Error(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	require.Equal(t, 1, inserts)
}
