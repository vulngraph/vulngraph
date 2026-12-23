package correlate

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func sweepFixture() []asset.Asset {
	return []asset.Asset{
		{ID: "i-1", Type: "ec2_instance", PublicIP: "198.51.100.7"},
		{ID: "lb-1", Type: "load_balancer", Metadata: map[string]string{"public": "true"}},
	}
}

// sweepServices builds the in-memory and the staged service over the same
// fixture: production runs the staged one, and both write the marker.
func sweepServices(w *fakeWriter, rules []Rule, assets []asset.Asset) map[string]*Service {
	return map[string]*Service{
		"memory": NewService(fakeLoader{assets: assets}, w, rules),
		"staged": NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: assets}}, w, rules).WithStagedViews(DefaultStagedViewLimits()),
	}
}

// A full sweep that wrote everything records the exposure rule's marker, with
// the version taken before the view was loaded.
func TestCorrelate_FullSweepRecordsMarker(t *testing.T) {
	for name := range sweepServices(&fakeWriter{}, nil, nil) {
		t.Run(name, func(t *testing.T) {
			w := &fakeWriter{}
			_, err := sweepServices(w, []Rule{InternetReachability{}}, sweepFixture())[name].Correlate(context.Background())
			require.NoError(t, err)
			require.Len(t, w.sweeps, 1)
			require.Equal(t, asset.ExposureReachabilityRule, w.sweeps[0].rule)
			require.False(t, w.sweeps[0].version.IsZero())
		})
	}
}

// A partial correlate evaluates a subset of the estate: it must not advance the
// marker, or every asset it never looked at would read as covered.
func TestPartialCorrelate_DoesNotAdvanceMarker(t *testing.T) {
	for name := range sweepServices(&fakeWriter{}, nil, nil) {
		t.Run(name, func(t *testing.T) {
			w := &fakeWriter{}
			_, err := sweepServices(w, []Rule{InternetReachability{}}, sweepFixture())[name].PartialCorrelate(context.Background(), []string{"lb-1"})
			require.NoError(t, err)
			require.NotEmpty(t, w.got, "the partial run did write edges")
			require.Empty(t, w.sweeps)
		})
	}
}

// A sweep that failed or was refused is not a sweep.
func TestCorrelate_NoMarkerWithoutACompleteSweep(t *testing.T) {
	t.Run("truncated view", func(t *testing.T) {
		w := &fakeWriter{}
		_, err := NewService(fakeLoader{assets: sweepFixture(), truncated: true}, w, []Rule{InternetReachability{}}).Correlate(context.Background())
		require.ErrorIs(t, err, ErrViewTruncated)
		require.Empty(t, w.sweeps)
	})
	t.Run("staged budget refusal", func(t *testing.T) {
		w := &fakeWriter{}
		limits := DefaultStagedViewLimits()
		limits.Rows = 1
		loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: sweepFixture()}}
		_, err := NewService(loader, w, []Rule{InternetReachability{}}).WithStagedViews(limits).Correlate(context.Background())
		require.ErrorIs(t, err, ErrStagedBudget)
		require.Empty(t, w.sweeps)
	})
	for name := range sweepServices(&fakeWriter{}, nil, nil) {
		t.Run("write error "+name, func(t *testing.T) {
			w := &fakeWriter{err: errors.New("down")}
			_, err := sweepServices(w, []Rule{InternetReachability{}}, sweepFixture())[name].Correlate(context.Background())
			require.Error(t, err)
			require.Empty(t, w.sweeps)
		})
		t.Run("another rule set records nothing "+name, func(t *testing.T) {
			w := &fakeWriter{}
			_, err := sweepServices(w, []Rule{DNSPointsTo{}}, sweepFixture())[name].Correlate(context.Background())
			require.NoError(t, err)
			require.Empty(t, w.sweeps)
		})
	}
}

// Withdrawals that could not be retracted leave stored exposure the sweep meant
// to remove, so the sweep is not complete: no marker, whether or not the caller
// requires the withdrawals. A required sweep fails; an optional one still
// publishes its edges.
func TestCorrelate_NoMarkerWhenWithdrawalsAreNotRetracted(t *testing.T) {
	for name := range sweepServices(&fakeWriter{}, nil, nil) {
		t.Run(name, func(t *testing.T) {
			w := &fakeWriter{staleErr: errors.New("clickhouse down")}
			svc := sweepServices(w, []Rule{InternetReachability{}}, withdrawalFixture())[name]
			n, err := svc.Correlate(t.Context())
			require.NoError(t, err)
			require.Positive(t, n)
			require.Empty(t, w.sweeps)
			_, err = svc.CorrelateForRefresh(t.Context())
			require.Error(t, err)
			require.Empty(t, w.sweeps)

			ok := &fakeWriter{}
			_, err = sweepServices(ok, []Rule{InternetReachability{}}, withdrawalFixture())[name].Correlate(t.Context())
			require.NoError(t, err)
			require.Len(t, ok.sweeps, 1)
		})
	}
}

// A marker write failure leaves the marker old (readers say unknown) but does
// not fail the sweep that already wrote its edges.
func TestCorrelate_MarkerWriteFailureDoesNotFailTheSweep(t *testing.T) {
	for name := range sweepServices(&fakeWriter{}, nil, nil) {
		t.Run(name, func(t *testing.T) {
			w := &fakeWriter{sweepErr: errors.New("down")}
			n, err := sweepServices(w, []Rule{InternetReachability{}}, sweepFixture())[name].Correlate(context.Background())
			require.NoError(t, err)
			require.Positive(t, n)
		})
	}
}
