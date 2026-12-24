package asset

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type recordingDriftRepo struct {
	viaPG, viaCH int
	truncated    bool
	withFindings []bool
	err          error
}

func (r *recordingDriftRepo) ReadDrift(_ context.Context, _ time.Duration, _ int, _ DriftKind, withFindings bool) (DriftRead, error) {
	r.viaCH++
	r.withFindings = append(r.withFindings, withFindings)
	return DriftRead{Events: []DriftEvent{{AssetID: "ch"}}, Truncated: r.truncated}, r.err
}

func (r *recordingDriftRepo) ReadPGDrift(_ context.Context, _ pgDriftPool, _ time.Duration, _ int, _ DriftKind, withFindings bool) (DriftRead, error) {
	r.viaPG++
	r.withFindings = append(r.withFindings, withFindings)
	return DriftRead{Events: []DriftEvent{{AssetID: "pg"}}, Truncated: r.truncated}, r.err
}

type nopDriftPool struct{}

func (nopDriftPool) Query(context.Context, string, ...any) (pgx.Rows, error) { return nil, nil }

func TestDriftSource_UsesPostgresOnlyWhenAPoolIsWired(t *testing.T) {
	repo := &recordingDriftRepo{}
	ev, err := (&DriftSource{repo: repo, pool: nopDriftPool{}}).Events(context.Background(), time.Hour, 10)
	require.NoError(t, err)
	require.Equal(t, "pg", ev[0].AssetID)

	ev, err = (&DriftSource{repo: repo}).Events(context.Background(), time.Hour, 10)
	require.NoError(t, err)
	require.Equal(t, "ch", ev[0].AssetID)
	require.Equal(t, 1, repo.viaPG)
	require.Equal(t, 1, repo.viaCH)
}

func TestDriftSource_WrapsRepoErrors(t *testing.T) {
	boom := errors.New("clickhouse down")
	ev, err := (&DriftSource{repo: &recordingDriftRepo{err: boom}}).Events(context.Background(), time.Hour, 10)
	require.ErrorIs(t, err, boom)
	require.Nil(t, ev)
}

func TestDriftSource_RecentSkipsFindingsAndReportsTruncation(t *testing.T) {
	repo := &recordingDriftRepo{truncated: true}
	src := &DriftSource{repo: repo}

	read, err := src.Recent(context.Background(), time.Hour, 10)
	require.NoError(t, err)
	require.True(t, read.Truncated)
	require.Equal(t, "ch", read.Events[0].AssetID)

	_, err = src.Events(context.Background(), time.Hour, 10)
	require.NoError(t, err)
	require.Equal(t, []bool{false, true}, repo.withFindings, "only the REST feed pays for the findings lookup")
}

// emptyRows is a pgx.Rows with no rows; the methods ReadPGDrift never calls
// on an empty result stay unimplemented.
type emptyRows struct{ pgx.Rows }

func (emptyRows) Close()     {}
func (emptyRows) Err() error { return nil }
func (emptyRows) Next() bool { return false }

type sqlRecordingPool struct{ queries []string }

func (p *sqlRecordingPool) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	p.queries = append(p.queries, sql)
	return emptyRows{}, nil
}

// A kind filter narrows the queries themselves: a filter applied after the
// limit to a feed of first sightings showed a blank Changed or Exposed page.
func TestReadPGDrift_KindNarrowsTheQueries(t *testing.T) {
	for kind, want := range map[DriftKind]struct {
		queries int
		clause  string
	}{
		"":                       {2, ""},
		DriftKindNewAsset:        {1, ""},
		DriftKindNewExposure:     {1, "prev_public_ip = '' AND curr_public_ip != ''"},
		DriftKindRemovedExposure: {1, "prev_public_ip != '' AND curr_public_ip = ''"},
		DriftKindChanged:         {1, "AND NOT (prev_public_ip = ''"},
	} {
		pool := &sqlRecordingPool{}
		_, err := (&CHRepo{}).ReadPGDrift(context.Background(), pool, time.Hour, 10, kind, false)
		require.NoError(t, err, kind)
		require.Len(t, pool.queries, want.queries, kind)
		last := pool.queries[len(pool.queries)-1]
		require.Contains(t, last, want.clause, kind)
		if kind == DriftKindNewAsset {
			require.NotContains(t, last, "prev_public_ip", "a new-asset read runs no change query")
		}
		require.False(t, strings.Contains(last, "%s"), "the kind clause placeholder is filled")
	}
}

func TestParseDriftKind(t *testing.T) {
	for _, ok := range []string{"", "new_asset", "new_exposure", "removed_exposure", "changed"} {
		_, valid := ParseDriftKind(ok)
		require.True(t, valid, ok)
	}
	_, valid := ParseDriftKind("exposed")
	require.False(t, valid)
}
