package asset

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func TestExposureTier(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	// The sweep's view was taken an hour ago and it finished 50 minutes ago.
	sweep := Sweep{ViewVersion: now.Add(-time.Hour), CompletedAt: now.Add(-50 * time.Minute)}
	wellBefore := sweep.ViewVersion.Add(-time.Hour)
	tier := func(v string) map[string]string { return map[string]string{EdgePropPublicAccess: v} }
	exposed := func(props map[string]string) Edge {
		return Edge{SrcID: "a", EdgeType: "exposed_to_internet", DstID: "internet", Properties: props}
	}
	lb := Asset{Type: "load_balancer"}
	cases := []struct {
		name    string
		a       Asset
		edges   []Edge
		sweep   Sweep
		written time.Time
		want    string
	}{
		{"confirmed edge", lb, []Edge{exposed(tier(PublicAccessConfirmed))}, sweep, wellBefore, PublicAccessConfirmed},
		{"possible edge", lb, []Edge{exposed(tier(PublicAccessPossible))}, sweep, wellBefore, PublicAccessPossible},
		{"untiered edge is possible", lb, []Edge{exposed(nil)}, sweep, wellBefore, PublicAccessPossible},
		{"strongest edge wins", lb, []Edge{exposed(tier(PublicAccessPossible)), exposed(tier(PublicAccessConfirmed))}, sweep, wellBefore, PublicAccessConfirmed},
		{"evaluated type, clean sweep, no edge", lb, nil, sweep, wellBefore, PublicAccessNone},
		{"observed none edge counts as no edge", lb, []Edge{exposed(tier(PublicAccessNone))}, sweep, wellBefore, PublicAccessNone},
		{"type no rule evaluates", Asset{Type: "dynamodb_table"}, nil, sweep, wellBefore, ExposureTierUnknown},
		{"collector could not grade", Asset{Type: "s3_bucket", Metadata: tier(ExposureTierUnknown)}, nil, sweep, wellBefore, ExposureTierUnknown},
		{"metadata claims possible", Asset{Type: "s3_bucket", Metadata: tier(PublicAccessPossible)}, nil, sweep, wellBefore, ExposureTierUnknown},
		{"metadata claims confirmed", Asset{Type: "s3_bucket", Metadata: tier(PublicAccessConfirmed)}, nil, sweep, wellBefore, ExposureTierUnknown},
		{"public flag without an edge", Asset{Type: "load_balancer", Metadata: map[string]string{"public": "true"}}, nil, sweep, wellBefore, ExposureTierUnknown},
		{"row written after the sweep view was taken", lb, nil, sweep, sweep.ViewVersion.Add(time.Minute), ExposureTierUnknown},
		{"row written within the clock skew of the view", lb, nil, sweep, sweep.ViewVersion.Add(-time.Minute), ExposureTierUnknown},
		// The collector stamped LastSeen when collection began, minutes before the
		// row was inserted after the view was taken. LastSeen is not the evidence.
		{"inserted after the view with an older LastSeen", Asset{Type: "load_balancer", LastSeen: sweep.ViewVersion.Add(-10 * time.Minute)}, nil, sweep, sweep.ViewVersion.Add(time.Minute), ExposureTierUnknown},
		{"dead pod the view excluded", Asset{Type: "k8s_pod", LastSeen: sweep.ViewVersion.Add(-ephemeralLivenessWindow - time.Hour)}, nil, sweep, wellBefore, ExposureTierUnknown},
		{"live pod", Asset{Type: "k8s_pod", LastSeen: sweep.ViewVersion.Add(-time.Hour)}, nil, sweep, wellBefore, PublicAccessNone},
		{"old load balancer is not ephemeral", Asset{Type: "load_balancer", LastSeen: sweep.ViewVersion.Add(-30 * 24 * time.Hour)}, nil, sweep, wellBefore, PublicAccessNone},
		{"no row write on record", lb, nil, sweep, time.Time{}, ExposureTierUnknown},
		{"no sweep on record", lb, nil, Sweep{}, wellBefore, ExposureTierUnknown},
		{"sweep older than the freshness window", lb, nil,
			Sweep{ViewVersion: now.Add(-graphschema.EdgeFreshnessWindow - time.Hour), CompletedAt: now.Add(-graphschema.EdgeFreshnessWindow - time.Minute)},
			wellBefore, ExposureTierUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			tc.a.ID = "a"
			repo.assets["a"] = tc.a
			repo.edges["a"] = tc.edges
			repo.sweep = tc.sweep
			repo.written = map[string]time.Time{"a": tc.written}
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
	t.Run("row write time", func(t *testing.T) {
		repo := newFakeRepo()
		repo.sweep = Sweep{ViewVersion: time.Now().Add(-time.Hour), CompletedAt: time.Now().Add(-time.Minute)}
		repo.writtenErr = errors.New("down")
		got, err := NewService(repo).ExposureTier(context.Background(), a)
		require.Error(t, err)
		require.Equal(t, ExposureTierUnknown, got)
	})
}

// The in-Go liveness rule must be the SQL one: the same window and types.
func TestEphemeralLivenessMatchesCondition(t *testing.T) {
	require.Contains(t, EphemeralLivenessCond, fmt.Sprintf("INTERVAL %d HOUR", int(ephemeralLivenessWindow.Hours())))
	for _, typ := range ephemeralTypes {
		require.Contains(t, EphemeralLivenessCond, "'"+typ+"'")
	}
}
