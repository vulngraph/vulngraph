package finding

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClusterScoreKnown(t *testing.T) {
	require.Equal(t, 48*time.Hour, StaleEnrichmentAfter)
	r := NewClustersResponse([]Cluster{{MaxScore: 0}, {MaxScore: 70, UnscoredCount: 2}}, 2)
	require.True(t, r.Items[0].MaxScoreKnown)
	require.False(t, r.Items[1].MaxScoreKnown)
	require.Equal(t, 2, r.Items[1].UnscoredCount)
	for _, q := range []string{clustersByCheck, clustersLatestRows} {
		require.True(t, strings.Contains(q, "countIf(score_band = '' OR enriched_at < toDateTime64(now() - INTERVAL 48 HOUR, 3))"))
	}
	require.Contains(t, clustersByCheck, "max(enriched_at) AS enr_at")
	require.NotContains(t, clustersByCheck, "max(enriched_at) AS enriched_at")
}
