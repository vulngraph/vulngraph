package compliance

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
)

func TestResourceScoreKnown(t *testing.T) {
	s := &Service{registry: checks.Default()}
	unknown := s.resourceFinding(finding.Finding{}, asset.Asset{}, false)
	known := s.resourceFinding(finding.Finding{ScoreBand: "monitor", EnrichedAt: time.Now()}, asset.Asset{}, false)
	p := NewResourcePageResponse(ResourcePage{Items: []ResourceFinding{unknown, known}}, false)
	require.False(t, p.Items[0].ScoreKnown)
	require.True(t, p.Items[1].ScoreKnown)
}
