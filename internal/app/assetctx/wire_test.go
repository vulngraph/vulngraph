package assetctx

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func wireOf(t *testing.T, v FindingView) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(b, &got))
	return got
}

func TestFindingView_WireShape(t *testing.T) {
	now := time.Now()
	epoch := time.Unix(0, 0).UTC()
	for name, tc := range map[string]struct {
		f          finding.Finding
		state      string
		enrichedAt bool
	}{
		"never enriched, epoch timestamp": {
			finding.Finding{ID: "f1", Severity: finding.SeverityHigh, EnrichedAt: epoch}, "never_enriched", false,
		},
		"never enriched, zero timestamp": {
			finding.Finding{ID: "f1"}, "never_enriched", false,
		},
		"enriched": {
			finding.Finding{ID: "f1", Score: 80, ScoreBand: "page", EnrichedAt: now}, "enriched", true,
		},
		"stale": {
			finding.Finding{ID: "f1", Score: 80, EnrichedAt: now.Add(-finding.StaleEnrichmentAfter - time.Hour)}, "stale", true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := wireOf(t, FindingView{Finding: tc.f})
			require.Equal(t, tc.state, got["enrichment_state"])
			if tc.enrichedAt {
				require.NotNil(t, got["enriched_at"])
			} else {
				require.Contains(t, got, "enriched_at", "the key is present and null, not absent")
				require.Nil(t, got["enriched_at"])
			}
			require.Nil(t, got["resolved_at"], "an unset lifecycle time is null, never 1970")
			require.Equal(t, "f1", got["id"])
			for _, goName := range []string{"ID", "Score", "ScoreBand", "EnrichedAt", "Finding"} {
				require.NotContains(t, got, goName, "the domain struct's field names are not the wire")
			}
		})
	}
}

func TestFindingView_WireKeepsSuppressionStanding(t *testing.T) {
	yes, no := true, false
	known := wireOf(t, FindingView{Finding: finding.Finding{ID: "f1"}, SuppressionKnown: true, IsSuppressed: &yes, ExceptionExpired: &no})
	require.Equal(t, true, known["suppression_known"])
	require.Equal(t, true, known["is_suppressed"])
	require.Equal(t, false, known["exception_expired"])

	unknown := wireOf(t, FindingView{Finding: finding.Finding{ID: "f1"}})
	require.Equal(t, false, unknown["suppression_known"])
	require.NotContains(t, unknown, "is_suppressed", "unmeasured is absent, never false")
	require.NotContains(t, unknown, "exception_expired")
}
