package diskscan

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// failingConns fails every opt-in read.
type failingConns struct{}

func (failingConns) DiskScanSettings(context.Context, string) (ConnectorSettings, error) {
	return ConnectorSettings{}, errors.New("postgres down")
}

func (failingConns) DiskScanEnabled(context.Context) ([]ConnectorSettings, error) {
	return nil, errors.New("postgres down")
}

func TestResolveAssetState(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		stamp, gap, connector string
		on, removed           bool
		wantState, wantGap    string
	}{
		{"off, never stamped", "", "", "c1", false, false, AssetNotEnabled, GapNotEnabled},
		{"off, stamped scanned before it was turned off", AssetScanned, "", "c1", false, false, AssetNotEnabled, GapNotEnabled},
		{"on, never stamped", "", "", "c1", true, false, AssetNone, GapNotRecorded},
		{"on, scanned", AssetScanned, "", "c1", true, false, AssetScanned, ""},
		{"on, none with a gap", AssetNone, GapEncryptedNoKey, "c1", true, false, AssetNone, GapEncryptedNoKey},
		{"no connector, never stamped", "", "", "", false, false, AssetNone, GapNoConnector},
		{"no connector, stamped", AssetNone, GapReadError, "", false, false, AssetNone, GapReadError},
		{"connector deleted", AssetScanned, "", "c1", false, true, AssetNotEnabled, GapConnectorRemoved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, gap := resolveAssetState(tc.stamp, tc.gap, tc.connector, tc.on, tc.removed)
			require.Equal(t, tc.wantState, state)
			require.Equal(t, tc.wantGap, gap)
		})
	}
}

// A VM whose disk was not read always carries a sentence saying why; a
// scanned one carries none.
func TestBuildAsset_ReasonForAnUnreadDisk(t *testing.T) {
	for _, tc := range []struct {
		state, gap, want string
	}{
		{AssetNotEnabled, GapNotEnabled, "disk scanning is off"},
		{AssetNone, GapNotRecorded, "no sync has recorded"},
		{AssetNone, GapNoConnector, "names no connector"},
		{AssetNone, "", "no disk scan has produced"},
		{AssetNone, "something_new", "something_new"},
		{AssetNotEnabled, GapConnectorRemoved, "no longer exists"},
	} {
		got := BuildAsset("i-1", tc.state, tc.gap, nil)
		require.Contains(t, got.Reason, tc.want, tc.gap)
	}
	require.Empty(t, BuildAsset("i-1", AssetScanned, "", nil).Reason)
}

func TestAssetState_ReadsTheConnectorsModeNow(t *testing.T) {
	svc, _, _, _ := newSvc(DiskScanModeOff, DiskScanModeExistingSnapshots)
	state, gap, err := svc.AssetState(context.Background(), "c0", "", "")
	require.NoError(t, err)
	require.Equal(t, AssetNotEnabled, state)
	require.Equal(t, GapNotEnabled, gap)

	state, gap, err = svc.AssetState(context.Background(), "c1", "", "")
	require.NoError(t, err)
	require.Equal(t, AssetNone, state)
	require.Equal(t, GapNotRecorded, gap)

	state, gap, err = svc.AssetState(context.Background(), "missing", "", "")
	require.NoError(t, err)
	require.Equal(t, AssetNotEnabled, state)
	require.Equal(t, GapConnectorRemoved, gap, "a deleted connector is said so, not called off")

	svc.conns = failingConns{}
	_, _, err = svc.AssetState(context.Background(), "c0", "", "")
	require.Error(t, err, "an unread opt-in is an error, never a state")
}
