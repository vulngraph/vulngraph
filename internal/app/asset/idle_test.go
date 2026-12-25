package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type idleFakeRepo struct {
	*fakeRepo
	idle     []IdleResource
	idleErr  error
	stale    int
	staleErr error
	limit    int
	fresh    time.Duration
}

func (r *idleFakeRepo) IdleCandidates(_ context.Context, fresh time.Duration, limit int) ([]IdleResource, error) {
	r.limit, r.fresh = limit, fresh
	if r.idleErr != nil {
		return nil, r.idleErr
	}
	if len(r.idle) > limit {
		return r.idle[:limit], nil
	}
	return r.idle, nil
}

func (r *idleFakeRepo) IdleStale(context.Context, time.Duration) (int, error) {
	return r.stale, r.staleErr
}

func freshBase() *fakeRepo {
	base := newFakeRepo()
	base.highWater = time.Now().Add(-time.Hour)
	return base
}

func TestIdleResources_HydratesNameOwnerAndEnvironment(t *testing.T) {
	base := freshBase()
	base.assets["vol-1"] = Asset{ID: "vol-1", Name: "scratch", Tags: map[string]string{"team": "payments", "env": "staging"}}
	base.assets["eip-1"] = Asset{ID: "eip-1", Name: "eip-1"}
	repo := &idleFakeRepo{fakeRepo: base, stale: 2, idle: []IdleResource{
		{ID: "vol-1", Type: "ebs_volume", Reason: IdleUnattachedVolume, SizeGB: 100, SizeKnown: true, VolumeType: "gp3"},
		{ID: "eip-1", Type: "elastic_ip", Reason: IdleUnassociatedIP},
	}}

	got, err := NewService(repo).IdleResources(context.Background())
	require.NoError(t, err)
	require.False(t, got.Truncated)
	require.Empty(t, got.Unread)
	require.Equal(t, 2, got.Stale, "stale resources are counted, not listed")
	require.Equal(t, IdleCandidateLimit+1, repo.limit, "reads one past the limit to detect truncation")
	require.Equal(t, IdleFreshness, repo.fresh, "the freshness filter is applied in the read itself")
	require.Len(t, got.Resources, 2)

	vol := got.Resources[0]
	require.Equal(t, "scratch", vol.Name)
	require.True(t, vol.OwnerKnown)
	require.Equal(t, "payments", vol.Owner.Team)
	require.Equal(t, EnvStaging, vol.Environment.Env)

	eip := got.Resources[1]
	require.True(t, eip.OwnerKnown, "resolution ran and found no owner: known, unowned")
	require.True(t, eip.Owner.Unowned())
	require.Equal(t, EnvUnknown, eip.Environment.Env)
}

func TestIdleResources_UncollectedTypesAreUnread(t *testing.T) {
	never := newFakeRepo() // no row of either type
	got, err := NewService(&idleFakeRepo{fakeRepo: never}).IdleResources(context.Background())
	require.NoError(t, err)
	require.Equal(t, IdleTypes, got.Unread, "no inventory of a type is unknown waste, not none")

	old := newFakeRepo()
	old.highWater = time.Now().Add(-3 * IdleFreshness)
	got, err = NewService(&idleFakeRepo{fakeRepo: old}).IdleResources(context.Background())
	require.NoError(t, err)
	require.Equal(t, IdleTypes, got.Unread, "a type not seen within the freshness window is not being collected")
}

func TestIdleResources_ReportsTruncation(t *testing.T) {
	idle := make([]IdleResource, IdleCandidateLimit+5)
	for i := range idle {
		idle[i] = IdleResource{ID: "eip", Type: "elastic_ip", Reason: IdleUnassociatedIP}
	}
	got, err := NewService(&idleFakeRepo{fakeRepo: freshBase(), idle: idle}).IdleResources(context.Background())
	require.NoError(t, err)
	require.True(t, got.Truncated)
	require.Len(t, got.Resources, IdleCandidateLimit)
}

func TestIdleResources_ErrorsAreNotEmptyReports(t *testing.T) {
	_, err := NewService(newFakeRepo()).IdleResources(context.Background())
	require.ErrorIs(t, err, ErrIdleUnsupported)

	boom := errors.New("clickhouse down")
	_, err = NewService(&idleFakeRepo{fakeRepo: freshBase(), idleErr: boom}).IdleResources(context.Background())
	require.ErrorIs(t, err, boom)

	_, err = NewService(&idleFakeRepo{fakeRepo: freshBase(), staleErr: boom}).IdleResources(context.Background())
	require.ErrorIs(t, err, boom)

	base := freshBase()
	base.byIDsErr = boom
	_, err = NewService(&idleFakeRepo{fakeRepo: base, idle: []IdleResource{{ID: "x"}}}).IdleResources(context.Background())
	require.ErrorIs(t, err, boom)
}

func TestIdleQueryShape(t *testing.T) {
	for name, q := range map[string]string{"idleCandidates": idleCandidates, "idleStaleCount": idleStaleCount} {
		require.Contains(t, q, EphemeralLivenessCond, "%s: UI-facing asset read must apply inventoryReadCond", name)
		require.Contains(t, q, "declared_cloud_identity", name)
		require.NotContains(t, q, "FINAL", "%s: filtered read, argMax never FINAL", name)
		require.Contains(t, q, "last_seen_at", "%s: freshness is filtered in the query", name)
	}
	require.Contains(t, idleCandidates, "toUInt32OrZero(size_gb) DESC", "the cap keeps the largest, not the lowest ids")
}

func TestParseSizeGB(t *testing.T) {
	for _, tc := range []struct {
		in    string
		n     int
		known bool
	}{
		{"100", 100, true},
		{"1", 1, true},
		{"0", 0, false},
		{"", 0, false},
		{"-3", 0, false},
		{"abc", 0, false},
	} {
		n, ok := parseSizeGB(tc.in)
		require.Equal(t, tc.n, n, tc.in)
		require.Equal(t, tc.known, ok, tc.in)
	}
}
