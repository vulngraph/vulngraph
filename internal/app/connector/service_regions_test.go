package connector

import (
	"context"
	"maps"
	"testing"
	"time"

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

func (f *fakeRepo) SetNotOffered(_ context.Context, id string, notOffered []NotOffered) error {
	sc, ok := f.rows[id]
	if !ok {
		return ErrNotFound
	}
	sc.NotOffered = decodeNotOffered(encodeNotOffered(notOffered))
	f.rows[id] = sc
	return nil
}

// The stored form round-trips, sorted and deduplicated, and drops an entry
// that names no region.
func TestNotOfferedEncoding(t *testing.T) {
	stored := encodeNotOffered([]NotOffered{
		{Region: "ap-south-2", What: "sagemaker models"}, {Region: "af-south-1", What: "rds proxies"},
		{Region: "ap-south-2", What: "sagemaker models"},
	})
	require.Equal(t, []string{"af-south-1/rds proxies", "ap-south-2/sagemaker models"}, stored)
	require.Equal(t, []NotOffered{{Region: "af-south-1", What: "rds proxies"}, {Region: "ap-south-2", What: "sagemaker models"}},
		decodeNotOffered(append(stored, "/orphan", "no-separator")))
}

func (f *fakeRepo) UnreachableScopes(_ context.Context, connectorID string) (map[string]time.Time, error) {
	return maps.Clone(f.unreachable[connectorID]), nil
}

func (f *fakeRepo) RecordUnreachableScopes(_ context.Context, connectorID string, unreachable, reached []string, at time.Time) error {
	if f.unreachable == nil {
		f.unreachable = map[string]map[string]time.Time{}
	}
	if f.unreachable[connectorID] == nil {
		f.unreachable[connectorID] = map[string]time.Time{}
	}
	for _, s := range reached {
		delete(f.unreachable[connectorID], s)
	}
	for _, s := range unreachable {
		if _, ok := f.unreachable[connectorID][s]; !ok {
			f.unreachable[connectorID][s] = at
		}
	}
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

// A scope's unreachable run starts at its first unreachable sweep, survives
// later unreachable sweeps, and ends the moment a sweep reaches it.
func TestRecordUnreachableScopes_KeepsTheFirstSighting(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, svc.RecordUnreachableScopes(ctx, "c", []string{"me-south-1"}, nil, first))
	require.NoError(t, svc.RecordUnreachableScopes(ctx, "c", []string{"me-south-1", "ap-east-1"}, []string{"eu-west-1"}, first.Add(time.Hour)))
	got, err := svc.UnreachableScopes(ctx, "c")
	require.NoError(t, err)
	require.Equal(t, map[string]time.Time{"me-south-1": first, "ap-east-1": first.Add(time.Hour)}, got)
	require.NoError(t, svc.RecordUnreachableScopes(ctx, "c", nil, []string{"me-south-1"}, first.Add(2*time.Hour)))
	got, err = svc.UnreachableScopes(ctx, "c")
	require.NoError(t, err)
	require.Equal(t, map[string]time.Time{"ap-east-1": first.Add(time.Hour)}, got, "reaching a scope ends its run")
}

// An aws_org connector takes excluded_regions for every account it manages:
// each child stores and resolves it, so the collector skips those regions in
// every member account.
func TestOrgChildrenInheritExcludedRegions(t *testing.T) {
	svc, repo, disc, org := newOrgFixture(t, map[string]string{ConfigKeyExcludedRegions: "me-south-1"})
	disc.accounts = []DiscoveredAccount{active("222222222222")}
	_, err := svc.ReconcileOrg(context.Background(), org.ID)
	require.NoError(t, err)
	childID := accountRow(t, repo, org.ID, "222222222222").ChildConnectorID
	child, err := svc.Get(context.Background(), childID)
	require.NoError(t, err)
	require.Equal(t, "me-south-1", child.Config[ConfigKeyExcludedRegions])

	_, err = svc.Create(context.Background(), TypeAWSOrg, "bad", orgConfig(map[string]string{ConfigKeyExcludedRegions: "not a region"}), "")
	require.ErrorIs(t, err, ErrInvalidConfig, "validated on aws_org as on aws")
}

// A child created before its org excluded regions inherits them on read.
func TestResolveChild_InheritsTheOrgsExcludedRegions(t *testing.T) {
	svc, _, _, org := newOrgFixture(t, map[string]string{ConfigKeyExcludedRegions: "ap-east-1"})
	resolved, _, err := svc.resolveChild(context.Background(), map[string]string{ChildKeyOrgConnectorID: org.ID, "role_arn": "r"})
	require.NoError(t, err)
	require.Equal(t, "ap-east-1", resolved[ConfigKeyExcludedRegions])
}
