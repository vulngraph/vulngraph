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

			// The batched read gives every id the single read's verdict.
			tier, why, err := svc.ExposureAssess(context.Background(), tc.a)
			require.NoError(t, err)
			batch, err := svc.ExposureAssessByIDs(context.Background(), []string{"a"})
			require.NoError(t, err)
			require.Equal(t, ExposureAssessment{Tier: tier, Why: why}, batch["a"])
		})
	}
}

// A page's workloads are assessed in a fixed number of reads however many
// there are, and any failed read fails the whole answer.
func TestExposureAssessByIDs_BoundedReads(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	repo := newFakeRepo()
	repo.sweep = Sweep{ViewVersion: now.Add(-time.Hour), CompletedAt: now.Add(-50 * time.Minute)}
	repo.written = map[string]time.Time{}
	var ids []string
	for i := range 200 {
		id := fmt.Sprintf("pod-%d", i)
		ids = append(ids, id)
		repo.assets[id] = Asset{ID: id, Type: "k8s_pod", LastSeen: now.Add(-2 * time.Hour), FirstDiscoveredAt: now.Add(-48 * time.Hour)}
		repo.written[id] = now.Add(-3 * time.Hour)
	}
	repo.written["pod-7"] = now // rewritten after the sweep's view
	ids = append(ids, "gone")
	svc := NewService(repo)
	svc.now = func() time.Time { return now }

	got, err := svc.ExposureAssessByIDs(context.Background(), ids)
	require.NoError(t, err)
	require.Len(t, got, len(ids))
	require.Equal(t, ExposureAssessment{Tier: PublicAccessNone}, got["pod-0"])
	require.Equal(t, ExposureUnknownRewritten, got["pod-7"].Why)
	require.Equal(t, ExposureUnknownNotInInventory, got["gone"].Why)
	require.Equal(t, []int{len(ids)}, repo.byIDsCallSizes, "one row read for every id")
	require.Equal(t, 1, repo.sweepReads, "one sweep marker read")
	require.Equal(t, 1, repo.writtenBatchReads, "one write-time read")

	for name, fail := range map[string]func(*fakeRepo){
		"rows":       func(r *fakeRepo) { r.byIDsErr = errors.New("down") },
		"sweep":      func(r *fakeRepo) { r.sweepErr = errors.New("down") },
		"write time": func(r *fakeRepo) { r.writtenErr = errors.New("down") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newFakeRepo()
			r.assets["pod-0"] = Asset{ID: "pod-0", Type: "k8s_pod"}
			fail(r)
			_, err := NewService(r).ExposureAssessByIDs(context.Background(), []string{"pod-0"})
			require.Error(t, err)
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

// HasExposureEdge is the any-tier entry-point check: confirmed, possible and
// untiered edges count, an observed none does not, and a read error is an error.
func TestHasExposureEdge(t *testing.T) {
	edge := func(props map[string]string) Edge {
		return Edge{SrcID: "a", EdgeType: "exposed_to_internet", DstID: "internet", Properties: props}
	}
	for name, tc := range map[string]struct {
		edges []Edge
		want  bool
	}{
		"confirmed": {[]Edge{edge(map[string]string{EdgePropPublicAccess: PublicAccessConfirmed})}, true},
		"possible":  {[]Edge{edge(map[string]string{EdgePropPublicAccess: PublicAccessPossible})}, true},
		"untiered":  {[]Edge{edge(nil)}, true},
		"none only": {[]Edge{edge(map[string]string{EdgePropPublicAccess: PublicAccessNone})}, false},
		"no edges":  {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeRepo()
			repo.edges["a"] = tc.edges
			got, err := NewService(repo).HasExposureEdge(context.Background(), "a")
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	t.Run("read error", func(t *testing.T) {
		got, err := NewService(edgeErrRepo{fakeRepo: newFakeRepo(), edgesErr: errors.New("down")}).HasExposureEdge(context.Background(), "a")
		require.Error(t, err)
		require.False(t, got)
	})
}

// The ephemeral check anchors conservatively: the SQL anchors the window at the
// newest pod last_seen when the view loads, which is no later than the sweep's
// view version, so a pod near the edge of the window reads unknown here.
func TestEphemeralAnchorIsConservative(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	sweep := Sweep{ViewVersion: now.Add(-time.Hour), CompletedAt: now.Add(-50 * time.Minute)}
	anchor := sweep.ViewVersion.Add(-ephemeralLivenessWindow + exposureClockSkew)
	for name, tc := range map[string]struct {
		lastSeen time.Time
		want     string
	}{
		"just inside the conservative anchor": {anchor.Add(time.Minute), PublicAccessNone},
		"just outside it":                     {anchor.Add(-time.Minute), ExposureTierUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeRepo()
			a := Asset{ID: "p", Type: "k8s_pod", LastSeen: tc.lastSeen}
			repo.assets["p"] = a
			repo.sweep = sweep
			repo.written = map[string]time.Time{"p": sweep.ViewVersion.Add(-time.Hour)}
			svc := NewService(repo)
			svc.now = func() time.Time { return now }
			got, err := svc.ExposureTier(context.Background(), a)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// The graph's reach walk seeds from exposed_to_internet edges, so it may call a
// node unreachable only when the same sweep ExposureTier requires stands behind
// those seeds. Without it every evaluated asset reads exposure unknown, and the
// edge fetch must say reach is incomplete rather than let the walk answer
// "no attack path" for all of them.
func TestAllEdges_ExposureUnsweptAgreesWithExposureTier(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	fresh := Sweep{ViewVersion: now.Add(-time.Hour), CompletedAt: now.Add(-50 * time.Minute)}
	stale := Sweep{ViewVersion: now.Add(-graphschema.EdgeFreshnessWindow - time.Hour), CompletedAt: now.Add(-graphschema.EdgeFreshnessWindow - time.Minute)}
	cases := []struct {
		name    string
		sweep   Sweep
		err     error
		unswept bool
	}{
		{"fresh sweep", fresh, nil, false},
		{"no sweep on record", Sweep{}, nil, true},
		{"sweep older than the freshness window", stale, nil, true},
		{"marker unreadable", fresh, errors.New("ch down"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			repo.sweep, repo.sweepErr = tc.sweep, tc.err
			svc := NewService(repo)
			svc.now = func() time.Time { return now }
			res, err := svc.AllEdges(context.Background(), SyncProjection{})
			require.NoError(t, err, "an unreadable marker degrades reach, it does not fail the fetch")
			require.Equal(t, tc.unswept, res.ExposureUnswept)
			require.Equal(t, !tc.unswept, res.ReachComplete())
			require.True(t, res.FetchComplete(), "the edges themselves were fetched in full")
		})
	}
}

func TestExposureClaimed(t *testing.T) {
	require.False(t, ExposureClaimed(Asset{Type: "ec2_instance", PublicIP: "203.0.113.7"}),
		"a public address is graded by the exposure rule, not claimed by the collector")
	require.True(t, ExposureClaimed(Asset{Metadata: map[string]string{"public": "true"}}))
	require.True(t, ExposureClaimed(Asset{Metadata: map[string]string{EdgePropPublicAccess: ExposureTierUnknown}}))
	require.False(t, ExposureClaimed(Asset{Metadata: map[string]string{EdgePropPublicAccess: PublicAccessNone}}))
}
