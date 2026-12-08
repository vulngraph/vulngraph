package asset

import (
	"context"
	"errors"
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

func (r *recordingDriftRepo) ReadDrift(_ context.Context, _ time.Duration, _ int, withFindings bool) (DriftRead, error) {
	r.viaCH++
	r.withFindings = append(r.withFindings, withFindings)
	return DriftRead{Events: []DriftEvent{{AssetID: "ch"}}, Truncated: r.truncated}, r.err
}

func (r *recordingDriftRepo) ReadPGDrift(_ context.Context, _ pgDriftPool, _ time.Duration, _ int, withFindings bool) (DriftRead, error) {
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
