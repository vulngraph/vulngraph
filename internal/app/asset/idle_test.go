package asset

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type idleFakeRepo struct {
	*fakeRepo
	idle    []IdleResource
	idleErr error
	limit   int
}

func (r *idleFakeRepo) IdleCandidates(_ context.Context, limit int) ([]IdleResource, error) {
	r.limit = limit
	if r.idleErr != nil {
		return nil, r.idleErr
	}
	if len(r.idle) > limit {
		return r.idle[:limit], nil
	}
	return r.idle, nil
}

func TestIdleResources_HydratesNameOwnerAndEnvironment(t *testing.T) {
	base := newFakeRepo()
	base.assets["vol-1"] = Asset{ID: "vol-1", Name: "scratch", Tags: map[string]string{"team": "payments", "env": "staging"}}
	base.assets["eip-1"] = Asset{ID: "eip-1", Name: "eip-1"}
	repo := &idleFakeRepo{fakeRepo: base, idle: []IdleResource{
		{ID: "eip-1", Type: "elastic_ip", Reason: IdleUnassociatedIP},
		{ID: "vol-1", Type: "ebs_volume", Reason: IdleUnattachedVolume, SizeGB: 100, SizeKnown: true, VolumeType: "gp3"},
	}}

	got, err := NewService(repo).IdleResources(context.Background())
	require.NoError(t, err)
	require.False(t, got.Truncated)
	require.Equal(t, IdleCandidateLimit+1, repo.limit, "reads one past the limit to detect truncation")
	require.Len(t, got.Resources, 2)

	vol := got.Resources[1]
	require.Equal(t, "scratch", vol.Name)
	require.True(t, vol.OwnerKnown)
	require.Equal(t, "payments", vol.Owner.Team)
	require.Equal(t, EnvStaging, vol.Environment.Env)

	eip := got.Resources[0]
	require.True(t, eip.OwnerKnown, "resolution ran and found no owner: known, unowned")
	require.True(t, eip.Owner.Unowned())
	require.Equal(t, EnvUnknown, eip.Environment.Env)
}

func TestIdleResources_ReportsTruncation(t *testing.T) {
	base := newFakeRepo()
	idle := make([]IdleResource, IdleCandidateLimit+5)
	for i := range idle {
		idle[i] = IdleResource{ID: "eip", Type: "elastic_ip", Reason: IdleUnassociatedIP}
	}
	got, err := NewService(&idleFakeRepo{fakeRepo: base, idle: idle}).IdleResources(context.Background())
	require.NoError(t, err)
	require.True(t, got.Truncated)
	require.Len(t, got.Resources, IdleCandidateLimit)
}

func TestIdleResources_ErrorsAreNotEmptyReports(t *testing.T) {
	_, err := NewService(newFakeRepo()).IdleResources(context.Background())
	require.ErrorIs(t, err, ErrIdleUnsupported)

	boom := errors.New("clickhouse down")
	_, err = NewService(&idleFakeRepo{fakeRepo: newFakeRepo(), idleErr: boom}).IdleResources(context.Background())
	require.ErrorIs(t, err, boom)

	base := newFakeRepo()
	base.byIDsErr = boom
	_, err = NewService(&idleFakeRepo{fakeRepo: base, idle: []IdleResource{{ID: "x"}}}).IdleResources(context.Background())
	require.ErrorIs(t, err, boom)
}

func TestIdleCandidatesQueryShape(t *testing.T) {
	require.Contains(t, idleCandidates, EphemeralLivenessCond, "UI-facing asset read must apply inventoryReadCond")
	require.Contains(t, idleCandidates, "declared_cloud_identity")
	require.NotContains(t, idleCandidates, "FINAL", "filtered read: argMax, never FINAL")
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
