package alertctx

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestFindingRefScoreKnown(t *testing.T) {
	refs := findingRefs([]FindingRef{findingRef(finding.Finding{}), findingRef(finding.Finding{ScoreBand: "monitor", EnrichedAt: time.Now()})})
	require.False(t, refs[0].ScoreKnown)
	require.True(t, refs[1].ScoreKnown)
}
