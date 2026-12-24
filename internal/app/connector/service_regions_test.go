package connector

import (
	"context"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"
)

func (f *fakeRepo) SetExcludedRegions(_ context.Context, id string, excluded, unreachable []string) error {
	sc, ok := f.rows[id]
	if !ok {
		return ErrNotFound
	}
	sc.ExcludedRegions, sc.UnreachableRegions = excluded, unreachable
	f.rows[id] = sc
	return nil
}

func withKey(cfg map[string]string, k, v string) map[string]string {
	out := maps.Clone(cfg)
	out[k] = v
	return out
}

func TestCreate_ValidatesExcludedRegions(t *testing.T) {
	for name, tc := range map[string]struct {
		typ   Type
		cfg   map[string]string
		valid bool
	}{
		"one region":               {TypeAWS, withKey(awsConfig, ConfigKeyExcludedRegions, "me-south-1"), true},
		"several, spaced":          {TypeAWS, withKey(awsConfig, ConfigKeyExcludedRegions, "me-south-1, ap-east-1"), true},
		"govcloud and sovereign":   {TypeAWS, withKey(awsConfig, ConfigKeyExcludedRegions, "us-gov-west-1,eusc-de-east-1"), true},
		"empty":                    {TypeAWS, withKey(awsConfig, ConfigKeyExcludedRegions, " "), true},
		"not a region":             {TypeAWS, withKey(awsConfig, ConfigKeyExcludedRegions, "middle-east"), false},
		"injection-shaped":         {TypeAWS, withKey(awsConfig, ConfigKeyExcludedRegions, "me-south-1;drop"), false},
		"excludes every listed":    {TypeAWS, withKey(withKey(awsConfig, "regions", "eu-west-1"), ConfigKeyExcludedRegions, "eu-west-1"), false},
		"leaves one listed region": {TypeAWS, withKey(withKey(awsConfig, "regions", "eu-west-1,me-south-1"), ConfigKeyExcludedRegions, "me-south-1"), true},
		"not an aws connector": {TypeKubernetes, map[string]string{ConfigKeyExcludedRegions: "me-south-1"},
			false},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := newTestService(t)
			_, err := svc.Create(context.Background(), tc.typ, "c-"+name, tc.cfg, "")
			if tc.valid {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidConfig)
		})
	}
}

func TestExcludedRegionList_SortedAndDeduplicated(t *testing.T) {
	require.Equal(t, []string{"ap-east-1", "me-south-1"},
		ExcludedRegionList(map[string]string{ConfigKeyExcludedRegions: "me-south-1, ap-east-1,me-south-1,"}))
	require.Empty(t, ExcludedRegionList(map[string]string{}))
}

func TestSetExcludedRegions_ReadBackOnTheConnector(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	created, err := svc.Create(ctx, TypeAWS, "prod", awsConfig, "")
	require.NoError(t, err)
	require.NoError(t, svc.SetExcludedRegions(ctx, created.ID, []string{"ap-east-1"}, []string{"me-south-1"}))
	got, err := svc.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, []string{"ap-east-1"}, got.ExcludedRegions)
	require.Equal(t, []string{"me-south-1"}, got.UnreachableRegions)
	resp := ToResponse(got)
	require.Equal(t, []string{"ap-east-1"}, resp.ExcludedRegions)
	require.Equal(t, []string{"me-south-1"}, resp.UnreachableRegions)
}
