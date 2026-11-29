//go:build integration

package finding

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The manual fixture contains twenty findings per resource, all enriched at40.
// Run against an isolated fixture only; ordinary CI does not seed a dense corpus.
func TestSignalRollupDenseBudget(t *testing.T) {
	if os.Getenv("PERF_SIGNAL_ROLLUP_DENSE") != "1" {
		t.Skip("manual dense fixture")
	}
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	require.NotEmpty(t, dsn)
	out := os.Getenv("PERF_SIGNAL_ROLLUP_DIR")
	require.NotEmpty(t, out)
	ch, err := db.NewCH(context.Background(), dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)
	type sample struct {
		QueryID        string        `json:"query_id"`
		Elapsed        time.Duration `json:"elapsed_ns"`
		Resources      int           `json:"resources"`
		AllocatedBytes uint64        `json:"allocated_bytes"`
		Exact          bool          `json:"exact"`
	}
	var samples []sample
	t.Cleanup(func() {
		b, err := json.MarshalIndent(samples, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(out, "production-samples.json"), append(b, '\n'), 0o600))
	})
	for range 3 {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		id := "dense-production-" + uuid.NewString()
		ctx := clickhouse.Context(context.Background(), clickhouse.WithQueryID(id))
		started := time.Now()
		got, err := repo.SignalsByResource(ctx)
		elapsed := time.Since(started)
		runtime.ReadMemStats(&after)
		s := sample{QueryID: id, Elapsed: elapsed, Resources: len(got), AllocatedBytes: after.TotalAlloc - before.TotalAlloc}
		samples = append(samples, s)
		require.NoError(t, err)
		require.Len(t, got, 1_000_000)
		seen := make([]bool, 1_000_000)
		for key, value := range got {
			require.True(t, strings.HasPrefix(key, "rollup-resource-"))
			i, err := strconv.Atoi(strings.TrimPrefix(key, "rollup-resource-"))
			require.NoError(t, err)
			require.GreaterOrEqual(t, i, 0)
			require.Less(t, i, len(seen))
			require.False(t, seen[i])
			seen[i] = true
			require.Equal(t, ResourceSignals{MaxScore: 40, Exploitable: true}, value)
		}
		samples[len(samples)-1].Exact = true
		t.Logf("query=%s elapsed=%s resources=%d allocations=%d", id, elapsed, len(got), s.AllocatedBytes)
	}
}
