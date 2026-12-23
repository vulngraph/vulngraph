package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func TestExposureTier(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	// The sweep's view was taken an hour ago and it finished 50 minutes ago.
	sweep := Sweep{ViewVersion: now.Add(-time.Hour), CompletedAt: now.Add(-50 * time.Minute)}
	tier := func(v string) map[string]string { return map[string]string{EdgePropPublicAccess: v} }
	exposed := func(props map[string]string) Edge {
		return Edge{SrcID: "a", EdgeType: "exposed_to_internet", DstID: "internet", Properties: props}
	}
	cases := []struct {
		name  string
		a     Asset
		edges []Edge
		sweep Sweep
		want  string
	}{
		{"confirmed edge", Asset{Type: "load_balancer"}, []Edge{exposed(tier(PublicAccessConfirmed))}, sweep, PublicAccessConfirmed},
		{"possible edge", Asset{Type: "load_balancer"}, []Edge{exposed(tier(PublicAccessPossible))}, sweep, PublicAccessPossible},
		{"untiered edge is possible", Asset{Type: "load_balancer"}, []Edge{exposed(nil)}, sweep, PublicAccessPossible},
		{"strongest edge wins", Asset{Type: "load_balancer"}, []Edge{exposed(tier(PublicAccessPossible)), exposed(tier(PublicAccessConfirmed))}, sweep, PublicAccessConfirmed},
		{"evaluated type, clean sweep, no edge", Asset{Type: "load_balancer", LastSeen: sweep.ViewVersion.Add(-time.Minute)}, nil, sweep, PublicAccessNone},
		{"observed none edge counts as no edge", Asset{Type: "load_balancer"}, []Edge{exposed(tier(PublicAccessNone))}, sweep, PublicAccessNone},
		{"type no rule evaluates", Asset{Type: "dynamodb_table"}, nil, sweep, ExposureTierUnknown},
		{"collector could not grade", Asset{Type: "s3_bucket", Metadata: tier(ExposureTierUnknown)}, nil, sweep, ExposureTierUnknown},
		{"metadata claims possible", Asset{Type: "s3_bucket", Metadata: tier(PublicAccessPossible)}, nil, sweep, ExposureTierUnknown},
		{"metadata claims confirmed", Asset{Type: "s3_bucket", Metadata: tier(PublicAccessConfirmed)}, nil, sweep, ExposureTierUnknown},
		{"public flag without an edge", Asset{Type: "load_balancer", Metadata: map[string]string{"public": "true"}}, nil, sweep, ExposureTierUnknown},
		{"asset written after the sweep view was taken", Asset{Type: "load_balancer", LastSeen: sweep.ViewVersion.Add(time.Minute)}, nil, sweep, ExposureTierUnknown},
		{"no sweep on record", Asset{Type: "load_balancer"}, nil, Sweep{}, ExposureTierUnknown},
		{"sweep older than the freshness window", Asset{Type: "load_balancer"}, nil, Sweep{ViewVersion: now.Add(-graphschema.EdgeFreshnessWindow - time.Hour), CompletedAt: now.Add(-graphschema.EdgeFreshnessWindow - time.Minute)}, ExposureTierUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			tc.a.ID = "a"
			repo.assets["a"] = tc.a
			repo.edges["a"] = tc.edges
			repo.sweep = tc.sweep
			svc := NewService(repo)
			svc.now = func() time.Time { return now }
			got, err := svc.ExposureTier(context.Background(), tc.a)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestExposureTier_ReadErrorsAreUnknown(t *testing.T) {
	a := Asset{ID: "a", Type: "load_balancer"}
	t.Run("edges", func(t *testing.T) {
		repo := edgeErrRepo{fakeRepo: newFakeRepo(), edgesErr: errors.New("down")}
		got, err := NewService(repo).ExposureTier(context.Background(), a)
		require.Error(t, err)
		require.Equal(t, ExposureTierUnknown, got)
	})
	t.Run("sweep time", func(t *testing.T) {
		repo := newFakeRepo()
		repo.sweepErr = errors.New("down")
		got, err := NewService(repo).ExposureTier(context.Background(), a)
		require.Error(t, err)
		require.Equal(t, ExposureTierUnknown, got)
	})
}
