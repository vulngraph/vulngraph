package asset

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func TestSweepCovers(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	view := now.Add(-time.Hour)
	fresh := Sweep{ViewVersion: view, CompletedAt: now.Add(-10 * time.Minute)}
	old := view.Add(-FirstSeenInsertMargin - time.Second)
	cases := []struct {
		name  string
		a     Asset
		sweep Sweep
		why   string
	}{
		{"fresh sweep, asset long known", Asset{FirstDiscoveredAt: old}, fresh, ""},
		{"no sweep on record", Asset{FirstDiscoveredAt: old}, Sweep{}, StaleNoSweep},
		{"sweep beyond the freshness window", Asset{FirstDiscoveredAt: old},
			Sweep{ViewVersion: view, CompletedAt: now.Add(-graphschema.EdgeFreshnessWindow - time.Minute)}, StaleNoSweep},
		{"first seen after the view", Asset{FirstDiscoveredAt: view.Add(time.Minute)}, fresh, StaleNewAsset},
		{"first seen inside the insert margin", Asset{FirstDiscoveredAt: view.Add(-FirstSeenInsertMargin + time.Second)}, fresh, StaleNewAsset},
		{"first seen exactly at the margin", Asset{FirstDiscoveredAt: view.Add(-FirstSeenInsertMargin)}, fresh, StaleNewAsset},
		{"first seen unknown", Asset{}, fresh, StaleNewAsset},
		{"epoch first seen is unknown", Asset{FirstDiscoveredAt: time.Unix(0, 0), DiscoveredAt: time.Unix(0, 0)}, fresh, StaleNewAsset},
		{"pin missing, discovered long ago", Asset{FirstDiscoveredAt: time.Unix(0, 0), DiscoveredAt: old}, fresh, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := SweepCovers(c.a, c.sweep, now)
			if c.why == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrBlastStale)
			assert.Contains(t, BlastStaleReason(err), c.why)
			assert.Contains(t, BlastUnmeasuredReason(err), c.why)
			assert.Empty(t, BlastUnwalkableReason(err), "a stale walk is not a structural one")
		})
	}
}

// The ClickHouse walk follows graph_edges through the freshness window. With
// no current sweep behind them, a role whose edges aged out "touches
// nothing", and an asset added since the sweep has no edges yet: both are
// unmeasured, never a radius of zero.
func TestBlastRadius_StaleSweepIsUnmeasured(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name  string
		setup func(*fakeRepo)
		why   string
	}{
		{"no sweep within the freshness window", func(r *fakeRepo) {
			r.sweep = Sweep{ViewVersion: now.Add(-50 * time.Hour), CompletedAt: now.Add(-49 * time.Hour)}
		}, StaleNoSweep},
		{"no sweep on record", func(r *fakeRepo) { r.sweep = Sweep{} }, StaleNoSweep},
		{"marker unreadable", func(r *fakeRepo) { r.sweepErr = errors.New("clickhouse: timeout") }, StaleMarkerError},
		{"seed first seen after the sweep's view", func(r *fakeRepo) {
			a := r.assets["role"]
			a.FirstDiscoveredAt = now
			r.assets["role"] = a
		}, StaleNewAsset},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo := newFakeRepo()
			repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
			repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket"}
			repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: "bucket", DstType: "s3_bucket", EdgeType: "can_access"}}
			c.setup(repo)
			svc := NewService(repo)

			for _, dir := range []Direction{DirAttack, DirOut, DirIn} {
				br, err := svc.BlastRadiusDir(t.Context(), "role", 2, dir)
				require.ErrorIs(t, err, ErrBlastStale, "direction %v", dir)
				assert.Contains(t, BlastStaleReason(err), c.why)
				require.Len(t, br.Assets, 1, "the seed alone: it carries the provenance")
				assert.Empty(t, br.Edges)
			}
			_, err := svc.BlastRadiusAccounts(t.Context(), "role", 2)
			require.ErrorIs(t, err, ErrBlastStale)
			assert.Contains(t, BlastStaleReason(err), c.why)
			require.ErrorIs(t, svc.BlastCorrelated(t.Context(), "role"), ErrBlastStale)
		})
	}

	t.Run("a covering sweep measures the walk", func(t *testing.T) {
		repo := newFakeRepo()
		repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
		repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket"}
		repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: "bucket", DstType: "s3_bucket", EdgeType: "can_access"}}
		svc := NewService(repo)
		br, err := svc.BlastRadius(t.Context(), "role", 2)
		require.NoError(t, err)
		assert.Len(t, br.Assets, 2)
		counts, err := svc.BlastRadiusAccounts(t.Context(), "role", 2)
		require.NoError(t, err)
		assert.Equal(t, 1, counts.Total)
	})

	t.Run("a failed first-seen read is a failed walk, never a measured one", func(t *testing.T) {
		repo := newFakeRepo()
		repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
		repo.firstSeenErr = errors.New("clickhouse: timeout")
		_, err := NewService(repo).BlastRadius(t.Context(), "role", 2)
		require.Error(t, err)
	})
}

// The REST walk answers a stale walk with a 503 naming why, never an empty 200.
func TestBlastRadius_StaleSweepIs503(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.sweep = Sweep{}
	rec := blastRequest(NewHandler(NewService(repo), nil), "role", "")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), StaleNoSweep)
}

// The engine load carries the view of the sweep behind its seeds, so the
// reach walk can tell an asset that sweep never evaluated; with no fresh
// sweep there is no view to vouch for anyone.
func TestAllEdges_ExposureView(t *testing.T) {
	repo := newFakeRepo()
	out, err := NewService(repo).AllEdges(t.Context(), SyncProjection{})
	require.NoError(t, err)
	assert.False(t, out.ExposureUnswept)
	assert.Equal(t, repo.sweep.ViewVersion, out.ExposureView)
	assert.Equal(t, repo.sweep.CompletedAt, out.ExposureSweptAt, "the graph serves its not-reached only while this sweep is fresh")

	repo.sweep = Sweep{}
	out, err = NewService(repo).AllEdges(t.Context(), SyncProjection{})
	require.NoError(t, err)
	assert.True(t, out.ExposureUnswept)
	assert.True(t, out.ExposureView.IsZero())
	assert.True(t, out.ExposureSweptAt.IsZero())
}

func TestFirstSeenAfterView(t *testing.T) {
	view := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	assert.False(t, FirstSeenAfterView(Asset{FirstDiscoveredAt: view.Add(-FirstSeenInsertMargin - time.Second)}, view))
	assert.True(t, FirstSeenAfterView(Asset{FirstDiscoveredAt: view.Add(-FirstSeenInsertMargin)}, view))
	assert.True(t, FirstSeenAfterView(Asset{}, view), "an unknown first-seen time is not evaluated")
	assert.True(t, FirstSeenAfterView(Asset{FirstDiscoveredAt: view.Add(-48 * time.Hour)}, time.Time{}), "a zero view holds nothing")
}

// Enrichment asks once per finding, so the marker read is reused for a
// minute; a failed read is never reused, and an old read is read again.
func TestBlastCorrelated_ReusesTheMarkerReadBriefly(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	svc := NewService(repo)
	now := time.Now()
	svc.now = func() time.Time { return now }

	repo.sweepErr = errors.New("clickhouse: timeout")
	require.ErrorIs(t, svc.BlastCorrelated(t.Context(), "role"), ErrBlastStale)
	repo.sweepErr = nil
	require.NoError(t, svc.BlastCorrelated(t.Context(), "role"), "a failed read is not remembered")
	require.NoError(t, svc.BlastCorrelated(t.Context(), "role"))
	assert.Equal(t, 2, repo.sweepReads, "a fresh read is reused")

	repo.sweep = Sweep{}
	now = now.Add(sweepMarkerTTL)
	require.ErrorIs(t, svc.BlastCorrelated(t.Context(), "role"), ErrBlastStale, "past the TTL the marker is read again")
	assert.Equal(t, 3, repo.sweepReads)
}

// CorrelationCurrent is the estate-wide half of SweepCovers over the same
// cached marker read: a failed read is an error, never "current".
func TestCorrelationCurrent(t *testing.T) {
	repo := newFakeRepo()
	svc := NewService(repo)
	now := time.Now()
	svc.now = func() time.Time { return now }

	repo.sweepErr = errors.New("clickhouse: timeout")
	_, err := svc.CorrelationCurrent(t.Context())
	require.Error(t, err)

	repo.sweepErr = nil
	repo.sweep = Sweep{CompletedAt: now.Add(-time.Hour)}
	current, err := svc.CorrelationCurrent(t.Context())
	require.NoError(t, err)
	assert.True(t, current)

	repo.sweep = Sweep{CompletedAt: now.Add(-graphschema.EdgeFreshnessWindow - time.Minute)}
	now = now.Add(sweepMarkerTTL)
	current, err = svc.CorrelationCurrent(t.Context())
	require.NoError(t, err)
	assert.False(t, current, "no sweep within the freshness window is not current")
}

// The sweep check reads a first-seen time at most once per unit of work, and
// not at all when the caller holds the asset row: the enrich path asks it for
// every finding, and the scoring walk, the engine count and the must-fix axis
// all ask about the same seed.
func TestBlastCorrelated_FirstSeenReadsAtMostOnce(t *testing.T) {
	stamped := Asset{ID: "role", Type: "iam_role", FirstDiscoveredAt: longBeforeAnySweep}
	newRepo := func() *fakeRepo {
		repo := newFakeRepo()
		repo.assets["role"] = stamped
		repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket", FirstDiscoveredAt: longBeforeAnySweep}
		repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: "bucket", DstType: "s3_bucket", EdgeType: "can_access"}}
		return repo
	}

	t.Run("the walk loads the seed, so it reads none", func(t *testing.T) {
		repo := newRepo()
		_, err := NewService(repo).BlastRadius(t.Context(), "role", 2)
		require.NoError(t, err)
		assert.Zero(t, repo.firstSeenReads)
	})
	t.Run("a seed in hand reads none", func(t *testing.T) {
		repo := newRepo()
		svc := NewService(repo)
		ctx := WithFirstSeen(t.Context(), stamped)
		require.NoError(t, svc.BlastCorrelated(ctx, "role"))
		_, err := svc.BlastRadiusAccounts(ctx, "role", 2)
		require.NoError(t, err)
		assert.Zero(t, repo.firstSeenReads)
	})
	t.Run("one unit of work reads once", func(t *testing.T) {
		repo := newRepo()
		svc := NewService(repo)
		ctx := WithFirstSeen(t.Context())
		for range 3 {
			require.NoError(t, svc.BlastCorrelated(ctx, "role"))
		}
		_, err := svc.BlastRadiusAccounts(ctx, "role", 2)
		require.NoError(t, err)
		assert.Equal(t, 1, repo.firstSeenReads)
	})
	t.Run("a row in hand without a first-seen time is read", func(t *testing.T) {
		repo := newRepo()
		ctx := WithFirstSeen(t.Context(), Asset{ID: "role"})
		require.NoError(t, NewService(repo).BlastCorrelated(ctx, "role"))
		assert.Equal(t, 1, repo.firstSeenReads)
	})
}

// A resource no asset row names is no asset, not one too new to have been
// correlated: it is ErrNotFound, never stale, or its finding would be
// re-enriched as "first seen after the newest sweep" forever.
func TestBlastCorrelated_MissingRowIsNotFoundNotStale(t *testing.T) {
	repo := newFakeRepo()
	err := NewService(repo).BlastCorrelated(t.Context(), "absent")
	require.ErrorIs(t, err, ErrNotFound)
	require.NotErrorIs(t, err, ErrBlastStale)
	assert.Empty(t, BlastUnmeasuredReason(err))
	_, err = NewService(repo).BlastRadiusAccounts(t.Context(), "absent", 2)
	require.ErrorIs(t, err, ErrNotFound)
	require.NotErrorIs(t, err, ErrBlastStale)
}

// ExposureAssess says why each unknown tier is unknown, from the one rule
// ExposureTier applies, so a reader that files the reasons apart (the decision
// fingerprint) cannot drift from the tier.
func TestExposureAssess_SaysWhy(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	sweep := Sweep{ViewVersion: now.Add(-time.Hour), CompletedAt: now.Add(-50 * time.Minute)}
	wellBefore := sweep.ViewVersion.Add(-time.Hour)
	known := sweep.ViewVersion.Add(-48 * time.Hour)
	lb := Asset{Type: "load_balancer", FirstDiscoveredAt: known}
	cases := []struct {
		name     string
		a        Asset
		sweep    Sweep
		sweepErr error
		written  time.Time
		tier     string
		why      ExposureUnknown
	}{
		{"swept, no edge", lb, sweep, nil, wellBefore, PublicAccessNone, ""},
		{"type no rule evaluates", Asset{Type: "dynamodb_table", FirstDiscoveredAt: known}, sweep, nil, wellBefore, ExposureTierUnknown, ExposureUnknownNotEvaluated},
		{"metadata claims exposure", Asset{Type: "load_balancer", FirstDiscoveredAt: known, Metadata: map[string]string{"public": "true"}}, sweep, nil, wellBefore, ExposureTierUnknown, ExposureUnknownClaimed},
		{"no fresh sweep", lb, Sweep{}, nil, wellBefore, ExposureTierUnknown, ExposureUnknownNoSweep},
		{"marker unreadable", lb, sweep, errors.New("down"), wellBefore, ExposureTierUnknown, ExposureUnknownNoSweep},
		{"dead pod the view excluded", Asset{Type: "k8s_pod", FirstDiscoveredAt: known, LastSeen: sweep.ViewVersion.Add(-ephemeralLivenessWindow - time.Hour)}, sweep, nil, wellBefore, ExposureTierUnknown, ExposureUnknownEphemeralGone},
		{"first seen after the view", Asset{Type: "load_balancer", FirstDiscoveredAt: sweep.ViewVersion}, sweep, nil, sweep.ViewVersion.Add(time.Minute), ExposureTierUnknown, ExposureUnknownNewAsset},
		{"known asset written again after the view", lb, sweep, nil, sweep.ViewVersion.Add(time.Minute), ExposureTierUnknown, ExposureUnknownRewritten},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo := newFakeRepo()
			c.a.ID = "a"
			repo.assets["a"] = c.a
			repo.sweep, repo.sweepErr = c.sweep, c.sweepErr
			repo.written = map[string]time.Time{"a": c.written}
			svc := NewService(repo)
			svc.now = func() time.Time { return now }
			tier, why, _ := svc.ExposureAssessByID(t.Context(), "a")
			assert.Equal(t, c.tier, tier)
			assert.Equal(t, c.why, why)
			plain, _ := svc.ExposureTier(t.Context(), c.a)
			assert.Equal(t, tier, plain, "the tier ExposureTier serves")
		})
	}

	t.Run("no asset row", func(t *testing.T) {
		tier, why, err := NewService(newFakeRepo()).ExposureAssessByID(t.Context(), "absent")
		require.NoError(t, err)
		assert.Equal(t, ExposureTierUnknown, tier)
		assert.Equal(t, ExposureUnknownNotInInventory, why)
	})
}
