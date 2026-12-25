package coverage

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// "Repos owning an asset" counts declarations: a defined_in row written for a
// mere mention, before mentions became mentioned_in, is not one.
func TestEdgeStageCountsDropLegacyMentions(t *testing.T) {
	require.Contains(t, qFreshEdgesBySrc, graphschema.LegacyMentionCond)
	require.Contains(t, qFreshEdgesByDst, graphschema.LegacyMentionCond)
}
