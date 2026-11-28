//go:build integration

package asset

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/perfassurance"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// Frozen literal-query control against the production bounded native-ID reader.
func TestObservationHistoryBatchCosts(t *testing.T) {
	if os.Getenv("PERF_ENVELOPE_ISOLATED") != "1" {
		t.Skip("requires isolated history transport fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	n, err := strconv.Atoi(os.Getenv("PERF_ENVELOPE_ASSETS"))
	require.NoError(t, err)
	dir := os.Getenv("PERF_ENVELOPE_DIR")
	admin, err := db.NewCH(ctx, os.Getenv("PERF_CLICKHOUSE_URL"), 1)
	require.NoError(t, err)
	defer admin.Close()
	app, err := db.NewCH(ctx, os.Getenv("PERF_APP_CLICKHOUSE_URL"), 1)
	require.NoError(t, err)
	defer app.Close()
	bootstrap, bootstrapErr := perfassurance.BootstrapWorker(ctx, app, admin, 1280, perfassurance.WorkerDatabaseQueries{
		Session: `SELECT name,value FROM system.settings WHERE name IN ('max_threads','max_memory_usage','max_execution_time','max_block_size','enable_shared_storage_snapshot_in_query')`,
		Server:  `SELECT name,value FROM system.server_settings WHERE name IN ('max_server_memory_usage','max_concurrent_queries')`,
	})
	b, err := json.MarshalIndent(bootstrap, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "runtime-bootstrap.json"), b, 0600))
	require.NoError(t, bootstrapErr)
	var samples []perfassurance.QuerySample
	report := map[string]any{"source": os.Getenv("PERF_COMMIT"), "fixture_version": 1, "assets": n, "physical_versions": 3, "query_concurrency": 1, "go_version": runtime.Version(),
		"scope": "three matched alternating pairs on one frozen three-version store; timestamp-only query phase, no writes, SDK transport, concurrent ingestion or whole-sync claim; candidate external ID data bounded to 10000 rows and 1 MiB raw ID bytes"}
	t.Cleanup(func() {
		report["passed"], report["samples"] = !t.Failed(), samples
		b, e := json.MarshalIndent(report, "", "  ")
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "history-batch-costs.json"), b, 0600))
	})
	// Freeze the version layout for both readers; the query must preserve
	// earlier observations, including expired pods and zero legacy first dates.
	require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES assets"))
	stamp := time.Now().UTC().Truncate(time.Second).Add(-30 * 24 * time.Hour)
	for version := range 3 {
		require.NoError(t, admin.Exec(ctx, `INSERT INTO assets
		(id,name,type,provider,account_id,metadata,discovered_at,first_discovered_at,last_seen,synced_at)
		SELECT concat('history-',leftPad(toString(number),9,'0')),'observed',
		if(number%3=0,'k8s_pod',if(number%3=1,'ec2_instance','iam_role')),'aws','synthetic',
		toJSONString(map('wide',repeat('p',if(number%100=0,16384,512)))),
		toDateTime(?)+toIntervalHour(?),if(number%7=0,toDateTime(?)-toIntervalHour(1),toDateTime(0)),
		toDateTime(?),fromUnixTimestamp64Nano(toInt64(?))
		FROM numbers(?) SETTINGS max_block_size=8192,max_threads=2`, stamp.Unix(), version, stamp.Unix(), stamp.Unix(), stamp.UnixNano()+int64(version)*int64(time.Second), n))
	}
	ids := make([]string, n+1)
	want := make(map[string]time.Time, n)
	for i := range n {
		id := fmt.Sprintf("history-%09d", i)
		ids[i] = id
		want[id] = stamp
		if i%7 == 0 {
			want[id] = stamp.Add(-time.Hour)
		}
	}
	ids[n] = "history-missing"
	repo := NewCHRepo(app)
	logAccess := perfassurance.QueryLogAccess{
		Flush: func(c context.Context) error { return admin.Exec(c, "SYSTEM FLUSH LOGS") },
		Select: `SELECT query,query_duration_ms,read_rows,read_bytes,memory_usage,exception,
		Settings['max_threads'],Settings['max_block_size'],ProfileEvents FROM system.query_log
		WHERE log_comment=? AND type!='QueryStart' ORDER BY event_time_microseconds
		SETTINGS max_threads=1,max_block_size=256`,
	}
	for repeat := range 3 {
		order := []string{"literal500", "external10000"}
		if repeat%2 == 1 {
			order[0], order[1] = order[1], order[0]
		}
		for _, variant := range order {
			var got map[string]time.Time
			sample, measuredErr := perfassurance.Measure(ctx, admin, logAccess, fmt.Sprintf("history-%s-%d", variant, repeat), func(c context.Context) error {
				var e error
				if variant == "literal500" {
					got, e = repo.literalHistoryBaseline(c, ids)
				} else {
					got, e = repo.FirstObservationsByIDs(c, ids)
				}
				return e
			})
			if measuredErr != nil {
				sample.Error = measuredErr.Error()
			}
			samples = append(samples, sample)
			require.NoError(t, measuredErr)
			require.Len(t, got, len(want))
			for id, stamp := range want {
				require.True(t, stamp.Equal(got[id]), id)
			}
			count := (len(ids) + 499) / 500
			if variant == "external10000" {
				count = (len(ids) + 9999) / 10000
			}
			require.Len(t, sample.Queries, count, "every expected terminal history query must exist")
			t.Logf("%s seconds=%.4f queries=%d alloc=%d", sample.Name, sample.Seconds, len(sample.Queries), sample.AllocatedBytes)
		}
	}
}

// Retain the pre-change reader so the baseline cannot move with production.
func (r *CHRepo) literalHistoryBaseline(ctx context.Context, ids []string) (map[string]time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	batches, err := dbutil.CHStringBatches(ids)
	if err != nil {
		return nil, fmt.Errorf("FirstObservationsByIDs: %w", err)
	}
	dates := make(map[string]time.Time, len(ids))
	for _, batch := range batches {
		readCtx := ctx
		if len(batch) <= 64 {
			readCtx = r.ch.WithQuerySettings(ctx, map[string]any{"max_threads": 1})
		}
		keys, args := dbutil.CHIn(batch)
		if err := r.ch.Select(readCtx, func(rows driver.Rows) error {
			for rows.Next() {
				var id string
				var observed, first time.Time
				if err := rows.Scan(&id, &observed, &first); err != nil {
					return err
				}
				dates[id] = earliest(observed, first)
			}
			return rows.Err()
		}, fmt.Sprintf(firstObservationsByIDs, keys), args...); err != nil {
			return nil, fmt.Errorf("FirstObservationsByIDs: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("FirstObservationsByIDs: %w", err)
	}
	return dates, nil
}
