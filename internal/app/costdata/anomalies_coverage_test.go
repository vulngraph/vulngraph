package costdata

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAnomaliesPageRequiresRecentSnapshots(t *testing.T) {
	now := time.Now()
	report := StatusReport{Run: RunState{Known: true, Enabled: true}, Connectors: []CollectStatus{{
		ConnectorID: "c1", Outcome: OutcomeOK, SnapshotsStored: 1, LastCollectedAt: now, LatestPeriod: now.Add(-24 * time.Hour),
	}}}
	require.True(t, NewAnomaliesPage(nil, report, "c1").CollectionKnown)
	report.Connectors[0].LastCollectedAt = now.Add(-40 * 24 * time.Hour)
	page := NewAnomaliesPage(nil, report, "c1")
	require.False(t, page.CollectionKnown)
	require.Equal(t, []string{"c1"}, page.UncoveredConnectors)
	report.Connectors[0].LastCollectedAt = now
	report.Connectors[0].LatestPeriod = now.Add(-40 * 24 * time.Hour)
	require.False(t, NewAnomaliesPage(nil, report, "c1").CollectionKnown)
}
