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
	err          error
}

func (r *recordingDriftRepo) DriftEvents(context.Context, time.Duration, int) ([]DriftEvent, error) {
	r.viaCH++
	return []DriftEvent{{AssetID: "ch"}}, r.err
}

func (r *recordingDriftRepo) PGDriftEvents(context.Context, pgDriftPool, time.Duration, int) ([]DriftEvent, error) {
	r.viaPG++
	return []DriftEvent{{AssetID: "pg"}}, r.err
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
