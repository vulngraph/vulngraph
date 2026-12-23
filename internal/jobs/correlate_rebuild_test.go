package jobs

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

// Without a river client in the context the enqueue only logs, so the log line
// is what shows that a rebuild was requested.
func TestCorrelateWorker_PartialRequestsEngineRebuild(t *testing.T) {
	engine := EngineSyncFn(func(context.Context) error { return nil })
	tests := []struct {
		name      string
		engine    EngineSyncer
		refreshID int64
		want      bool
	}{
		{"untracked partial", engine, 0, true},
		{"tracked refresh queues its own stage", engine, 7, false},
		{"graph disabled", nil, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			previous := zlog.Logger
			zlog.Logger = zerolog.New(&buf)
			t.Cleanup(func() { zlog.Logger = previous })
			w := &CorrelateWorker{correlate: &fakeCorrelator{}, engine: tt.engine}
			job := correlateJob(time.Now(), []string{"i-123"})
			job.Args.RefreshID = tt.refreshID
			_ = w.Work(t.Context(), job)
			require.Equal(t, tt.want, strings.Contains(buf.String(), "graph engine rebuild enqueue failed"))
		})
	}
}
