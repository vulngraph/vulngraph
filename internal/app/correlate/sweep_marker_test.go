package correlate

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func sweepFixture() (fakeLoader, []Rule) {
	loader := fakeLoader{assets: []asset.Asset{
		{ID: "i-1", Type: "ec2_instance", PublicIP: "198.51.100.7"},
		{ID: "lb-1", Type: "load_balancer", Metadata: map[string]string{"public": "true"}},
	}}
	return loader, []Rule{InternetReachability{}}
}

// A full sweep that wrote everything records the exposure rule's marker, with
// the version taken before the view was loaded.
func TestCorrelate_FullSweepRecordsMarker(t *testing.T) {
	loader, rules := sweepFixture()
	w := &fakeWriter{}
	_, err := NewService(loader, w, rules).Correlate(context.Background())
	require.NoError(t, err)
	require.Len(t, w.sweeps, 1)
	require.Equal(t, asset.ExposureReachabilityRule, w.sweeps[0].rule)
	require.False(t, w.sweeps[0].version.IsZero())
}

// A partial correlate evaluates a subset of the estate: it must not advance the
// marker, or every asset it never looked at would read as covered.
func TestPartialCorrelate_DoesNotAdvanceMarker(t *testing.T) {
	loader, rules := sweepFixture()
	w := &fakeWriter{}
	_, err := NewService(loader, w, rules).PartialCorrelate(context.Background(), []string{"lb-1"})
	require.NoError(t, err)
	require.Empty(t, w.sweeps)
}

// A sweep that failed or was refused is not a sweep.
func TestCorrelate_NoMarkerWithoutACompleteSweep(t *testing.T) {
	loader, rules := sweepFixture()
	t.Run("truncated view", func(t *testing.T) {
		truncated := loader
		truncated.truncated = true
		w := &fakeWriter{}
		_, err := NewService(truncated, w, rules).Correlate(context.Background())
		require.ErrorIs(t, err, ErrViewTruncated)
		require.Empty(t, w.sweeps)
	})
	t.Run("write error", func(t *testing.T) {
		w := &fakeWriter{err: errors.New("down")}
		_, err := NewService(loader, w, rules).Correlate(context.Background())
		require.Error(t, err)
		require.Empty(t, w.sweeps)
	})
	t.Run("another rule set records nothing", func(t *testing.T) {
		w := &fakeWriter{}
		_, err := NewService(loader, w, []Rule{DNSPointsTo{}}).Correlate(context.Background())
		require.NoError(t, err)
		require.Empty(t, w.sweeps)
	})
}

// A marker write failure leaves the marker old (readers say unknown) but does
// not fail the sweep that already wrote its edges.
func TestCorrelate_MarkerWriteFailureDoesNotFailTheSweep(t *testing.T) {
	loader, rules := sweepFixture()
	w := &fakeWriter{sweepErr: errors.New("down")}
	n, err := NewService(loader, w, rules).Correlate(context.Background())
	require.NoError(t, err)
	require.Positive(t, n)
}
