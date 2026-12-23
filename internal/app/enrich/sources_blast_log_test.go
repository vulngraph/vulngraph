package enrich

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

// A seed outside the loaded topology is expected between a sync and the next
// graph rebuild; it falls back to ClickHouse at debug level. Any other engine
// error keeps the warning. Both fall back to the same ClickHouse answer.
func TestBlastRadius_EngineCountFailureLogLevel(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantLevel string
	}{
		{"seed missing is debug", fmt.Errorf("count: %w", graphstore.ErrBlastSeedMissing), `"level":"debug"`},
		{"other error stays warn", errors.New("engine unavailable"), `"level":"warn"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			orig := zlog.Logger
			zlog.Logger = zerolog.New(&buf).Level(zerolog.DebugLevel)
			t.Cleanup(func() { zlog.Logger = orig })

			src := BlastRadius{Counter: fakeCounter{err: tt.err}, Provider: fakeBlast{count: 7}}
			n, bd, err := src.countWithBreakdown(context.Background(), "r-1")

			require.NoError(t, err)
			require.Equal(t, 7, n, "the ClickHouse fallback answer is returned either way")
			require.NotNil(t, bd)
			require.Contains(t, buf.String(), "falling back to ClickHouse")
			require.Contains(t, buf.String(), tt.wantLevel)
			require.Equal(t, 1, bytes.Count(buf.Bytes(), []byte("\n")), "exactly one line logged")
		})
	}
}
