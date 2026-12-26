//go:build integration

package jobs

import (
	"context"
	"testing"
	"time"
)

// startTestEngine runs engineRefreshLoop over sync for the rest of the test,
// as worker.go does for a process holding the graph, with an in-memory
// request counter and a fast poll.
func startTestEngine(t *testing.T, ctx context.Context, sync EngineSyncer, state EngineState) *EngineRefresher {
	t.Helper()
	r := NewEngineRefresher(sync, state, &fakeRefreshCounter{}, &fakeLoadSetMarker{}, nil)
	r.interval, r.jitter = 100*time.Millisecond, 0
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(runCtx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return r
}

// syncRequester syncs inline for every request, full or partial: a test's
// correlate then leaves the graph current when its job completes.
type syncRequester struct{ sync EngineSyncFn }

func (s syncRequester) Request(ctx context.Context) error        { return s.sync(ctx) }
func (s syncRequester) RequestPartial(ctx context.Context) error { return s.sync(ctx) }
