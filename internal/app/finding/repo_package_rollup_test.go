package finding

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"
)

// rollupRows is a driver.Rows that serves canned rows to Scan.
type rollupRows struct {
	driver.Rows
	rows [][]any
	i    int
}

func (r *rollupRows) Next() bool { r.i++; return r.i <= len(r.rows) }
func (r *rollupRows) Err() error { return nil }
func (r *rollupRows) Scan(dest ...any) error {
	for i, v := range r.rows[r.i-1] {
		switch d := dest[i].(type) {
		case *string:
			*d = v.(string)
		case *uint8:
			*d = v.(uint8)
		case *uint64:
			*d = v.(uint64)
		default:
			return errors.New("unexpected scan target")
		}
	}
	return nil
}

// scriptedSelector answers the counts query and the top query of each batch
// from fixed rows, or fails the one named by failOn.
type scriptedSelector struct {
	counts, top map[int][][]any // by batch index
	failOn      string          // "counts" or "top"
	batch       int
	topCalls    int
}

func (s *scriptedSelector) WithQuerySettings(ctx context.Context, _ map[string]any) context.Context {
	return ctx
}

func (s *scriptedSelector) Select(_ context.Context, scan func(driver.Rows) error, query string, _ ...any) error {
	if strings.HasPrefix(query, "SELECT id,") {
		s.topCalls++
		if s.failOn == "top" {
			return errors.New("clickhouse down")
		}
		return scan(&rollupRows{rows: s.top[s.batch-1]})
	}
	if s.failOn == "counts" {
		return errors.New("clickhouse down")
	}
	s.batch++
	return scan(&rollupRows{rows: s.counts[s.batch-1]})
}

func manyIDs(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("pkg:deb/x/p%d@1", i)
	}
	return ids
}

func TestRollupOpenOnPackages_TopReadFailureIsAnError(t *testing.T) {
	sel := &scriptedSelector{
		counts: map[int][][]any{0: {{"high", uint8(0), uint64(2), uint8(70), uint64(0)}}},
		failOn: "top",
	}
	got, err := rollupOpenOnPackages(context.Background(), sel, []string{"pkg:a@1"}, 5)
	require.ErrorContains(t, err, "top")
	require.Zero(t, got.Total, "the counts that were read are not returned beside a failed top read")
	require.Equal(t, 1, sel.topCalls)
}

func TestRollupOpenOnPackages_CountsReadFailureIsAnError(t *testing.T) {
	_, err := rollupOpenOnPackages(context.Background(), &scriptedSelector{failOn: "counts"}, []string{"pkg:a@1"}, 5)
	require.ErrorContains(t, err, "counts")
}

// A batch whose best score is below the current top's lowest cannot enter the
// list, so its top query is not run.
func TestRollupOpenOnPackages_TopQuerySkippedForBatchesThatCannotContribute(t *testing.T) {
	sel := &scriptedSelector{
		counts: map[int][][]any{
			0: {{"high", uint8(0), uint64(2), uint8(90), uint64(0)}},
			1: {{"low", uint8(0), uint64(3), uint8(20), uint64(0)}},
			2: {{"high", uint8(1), uint64(1), uint8(95), uint64(0)}},
		},
		top: map[int][][]any{
			0: {{"a1", uint8(90), uint8(0)}, {"a2", uint8(80), uint8(0)}},
			2: {{"c1", uint8(95), uint8(1)}},
		},
	}
	// 1100 ids span three batches (500, 500, 100).
	got, err := rollupOpenOnPackages(context.Background(), sel, manyIDs(1100), 2)
	require.NoError(t, err)
	require.Equal(t, 6, got.Total)
	require.Equal(t, 1, got.KEV)
	require.Equal(t, uint8(95), got.MaxScore)
	require.Equal(t, 2, sel.topCalls, "the second batch (max 20 < 80) is not asked for its top")
	var ids []string
	for _, r := range got.TopRefs {
		ids = append(ids, r.ID)
	}
	require.Equal(t, []string{"c1", "a1"}, ids)
}

func refIDs(c RollupCounts) []string {
	var ids []string
	for _, r := range c.TopRefs {
		ids = append(ids, r.ID)
	}
	return ids
}

// A batch whose best score only ties the current worst top score can still
// win the tie with a known-exploited finding, so its top query must run.
func TestRollupOpenOnPackages_TieWithKEVStillReadsTheTop(t *testing.T) {
	sel := &scriptedSelector{
		counts: map[int][][]any{
			0: {{"high", uint8(0), uint64(2), uint8(90), uint64(0)}},
			1: {{"high", uint8(1), uint64(1), uint8(80), uint64(0)}},
		},
		top: map[int][][]any{
			0: {{"a1", uint8(90), uint8(0)}, {"a2", uint8(80), uint8(0)}},
			1: {{"k1", uint8(80), uint8(1)}},
		},
	}
	got, err := rollupOpenOnPackages(context.Background(), sel, manyIDs(600), 2)
	require.NoError(t, err)
	require.Equal(t, 2, sel.topCalls)
	require.Equal(t, []string{"a1", "k1"}, refIDs(got), "the KEV wins the tie at 80")
}

// While fewer than top refs are held, every batch is read: nothing is yet
// worse than the list's missing places.
func TestRollupOpenOnPackages_UnfilledTopReadsEveryBatch(t *testing.T) {
	sel := &scriptedSelector{
		counts: map[int][][]any{
			0: {{"high", uint8(0), uint64(2), uint8(90), uint64(0)}},
			1: {{"low", uint8(0), uint64(1), uint8(10), uint64(0)}},
		},
		top: map[int][][]any{
			0: {{"a1", uint8(90), uint8(0)}, {"a2", uint8(80), uint8(0)}},
			1: {{"b1", uint8(10), uint8(0)}},
		},
	}
	got, err := rollupOpenOnPackages(context.Background(), sel, manyIDs(600), 3)
	require.NoError(t, err)
	require.Equal(t, []string{"a1", "a2", "b1"}, refIDs(got))
}

// The bar a batch must clear is the list's worst place, not its best.
func TestRollupOpenOnPackages_BatchBetweenWorstAndBestIsRead(t *testing.T) {
	sel := &scriptedSelector{
		counts: map[int][][]any{
			0: {{"high", uint8(0), uint64(2), uint8(90), uint64(0)}},
			1: {{"high", uint8(0), uint64(1), uint8(85), uint64(0)}},
		},
		top: map[int][][]any{
			0: {{"a1", uint8(90), uint8(0)}, {"a2", uint8(80), uint8(0)}},
			1: {{"b1", uint8(85), uint8(0)}},
		},
	}
	got, err := rollupOpenOnPackages(context.Background(), sel, manyIDs(600), 2)
	require.NoError(t, err)
	require.Equal(t, []string{"a1", "b1"}, refIDs(got))
}
