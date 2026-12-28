package finding

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A stale or never-enriched score is not a current measurement.
func TestScoreKnown(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		f    Finding
		want bool
	}{
		"zero time":      {f: Finding{}, want: false},
		"epoch sentinel": {f: Finding{EnrichedAt: time.Unix(0, 0).UTC()}, want: false},
		"kev-only write": {f: Finding{EnrichedAt: now}, want: false},
		"enriched":       {f: Finding{Score: 0, ScoreBand: "monitor", EnrichedAt: now}, want: true},
		"stale":          {f: Finding{Score: 40, ScoreBand: "monitor", EnrichedAt: now.Add(-StaleEnrichmentAfter - time.Hour)}, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, ScoreKnown(tc.f))
		})
	}
}

func TestPackageRollupCountsStaleScores(t *testing.T) {
	require.Equal(t, 48*time.Hour, StaleEnrichmentAfter)
	require.Contains(t, rollupCountsQuery, "countIf(score_band = '' OR enr_at < toDateTime64(now() - INTERVAL 48 HOUR, 3))")
}

func TestKEVOnlyWritesRemainInScoringBacklog(t *testing.T) {
	q, _, err := listKeysQuery(Filter{Unenriched: true})
	require.NoError(t, err)
	require.Contains(t, q, "score_band = '' OR enriched_at <")
	for _, query := range []string{sweepEligibleKeys, sweepCandidateRowsQ} {
		require.Contains(t, query, "if(argMax(score_band,enriched_at)='',toDateTime64(0,3),max(enriched_at)) AS enr_at")
	}
}
