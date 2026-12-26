package jobs

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// fakeRows serves fixed rows; the row at scanErrAt fails to scan and err is
// returned by Err after the last row.
type fakeRows struct {
	pgx.Rows
	rows      [][]any
	i         int
	scanErrAt int
	err       error
}

func (r *fakeRows) Next() bool { r.i++; return r.i <= len(r.rows) }
func (r *fakeRows) Close()     {}
func (r *fakeRows) Err() error { return r.err }
func (r *fakeRows) Scan(dest ...any) error {
	if r.i-1 == r.scanErrAt {
		return errors.New("cannot scan")
	}
	for k, d := range dest {
		reflect.ValueOf(d).Elem().Set(reflect.ValueOf(r.rows[r.i-1][k]))
	}
	return nil
}

type fakeQuerier struct {
	rows *fakeRows
	err  error
}

func (q fakeQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	if q.err != nil {
		return nil, q.err
	}
	return q.rows, nil
}

func laneRows(scanErrAt int, err error, rows ...[]any) fakeQuerier {
	return fakeQuerier{rows: &fakeRows{rows: rows, scanErrAt: scanErrAt, err: err}}
}

func TestReadLaneStatsAgeIsFromTheOldestAvailableJob(t *testing.T) {
	read := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	oldest := read.Add(-90 * time.Second)
	stats, err := ReadLaneStats(t.Context(), laneRows(-1, nil,
		[]any{queueEnrich, int64(40), int64(10), &oldest, read},
		[]any{"sync", int64(0), int64(3), (*time.Time)(nil), read},
	))
	require.NoError(t, err)
	byQueue := map[string]LaneStat{}
	for _, s := range stats {
		byQueue[s.Queue] = s
	}
	require.Equal(t, LaneStat{Queue: queueEnrich, Available: 40, Running: 10, OldestAvailable: 90 * time.Second}, byQueue[queueEnrich])
	require.Equal(t, LaneStat{Queue: "sync", Running: 3}, byQueue["sync"], "nothing available waits zero")
	for queue := range queueWorkerCounts {
		_, ok := byQueue[queue]
		require.Truef(t, ok, "lane %q must be reported even with no jobs", queue)
	}
	require.Equal(t, LaneStat{Queue: queueRespond}, byQueue[queueRespond], "a lane with no rows is measured empty")
}

// A failed read must return no lanes, not a list in which every lane reads
// empty: the publisher would otherwise tell the autoscaler to scale in.
func TestReadLaneStatsErrorReturnsNoLanes(t *testing.T) {
	read := time.Now()
	for name, q := range map[string]fakeQuerier{
		"query": {err: errors.New("connection refused")},
		"scan":  laneRows(0, nil, []any{"sync", int64(1), int64(0), &read, read}),
		"rows":  laneRows(-1, errors.New("conn reset"), []any{"sync", int64(1), int64(0), &read, read}),
	} {
		t.Run(name, func(t *testing.T) {
			stats, err := ReadLaneStats(t.Context(), q)
			require.Error(t, err)
			require.Nil(t, stats)
		})
	}
}

func TestLogQueueStatsLogsAFailedQueryAndNoCounts(t *testing.T) {
	out := captureLog(t, func() {
		LogQueueStats(t.Context(), fakeQuerier{err: errors.New("connection refused")})
	})
	require.Contains(t, out, "connection refused")
	require.Contains(t, out, `"level":"warn"`)
	require.NotContains(t, out, `"queues"`)
}

func TestLogQueueStatsSkipsAnUnreadableRowAndSaysSo(t *testing.T) {
	out := captureLog(t, func() {
		LogQueueStats(t.Context(), laneRows(1, nil,
			[]any{"sync", "available", 4},
			[]any{"enrich", "available", 9},
		))
	})
	require.Contains(t, out, "unreadable row skipped")
	require.Contains(t, out, `"queue":"sync"`)
	require.NotContains(t, out, `"queue":"enrich"`, "the unreadable row must not be emitted, not even as 0")
	require.Contains(t, out, `"partial":true`)
}

func TestLogQueueStatsIterationErrorLogsNoCounts(t *testing.T) {
	out := captureLog(t, func() {
		LogQueueStats(t.Context(), laneRows(-1, errors.New("conn reset"), []any{"sync", "available", 4}))
	})
	require.Contains(t, out, "conn reset")
	require.NotContains(t, out, `"queues"`)
}
