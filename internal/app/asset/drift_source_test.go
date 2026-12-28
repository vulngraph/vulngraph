package asset

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type recordingDriftRepo struct {
	viaPG, viaCH  int
	truncated     bool
	contextFailed bool
	withFindings  []bool
	err           error
}

func (r *recordingDriftRepo) ReadDrift(_ context.Context, q DriftQuery) (DriftRead, error) {
	r.viaCH++
	r.withFindings = append(r.withFindings, q.WithFindings)
	return DriftRead{Events: []DriftEvent{{AssetID: "ch"}}, Truncated: r.truncated}, r.err
}

func (r *recordingDriftRepo) ReadPGDrift(_ context.Context, _ pgDriftPool, q DriftQuery) (DriftRead, error) {
	r.viaPG++
	r.withFindings = append(r.withFindings, q.WithFindings)
	return DriftRead{Events: []DriftEvent{{AssetID: "pg"}}, Truncated: r.truncated, ContextFailed: r.contextFailed}, r.err
}

func TestDriftEvents_ContextFailureIsAnError(t *testing.T) {
	h := NewDriftHandler(&DriftSource{repo: &recordingDriftRepo{contextFailed: true}, pool: nopDriftPool{}}, nil)
	rec := httptest.NewRecorder()
	h.Events(rec, httptest.NewRequest(http.MethodGet, "/api/drift/events", nil))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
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

func TestDriftSource_ReadSkipsFindingsUnlessAskedAndReportsTruncation(t *testing.T) {
	repo := &recordingDriftRepo{truncated: true}
	src := &DriftSource{repo: repo}

	read, err := src.Read(context.Background(), DriftQuery{Since: time.Hour, Limit: 10})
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
		_, err := (&CHRepo{}).ReadPGDrift(context.Background(), pool, DriftQuery{Since: time.Hour, Limit: 10, Kind: kind})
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
