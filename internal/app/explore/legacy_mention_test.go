package explore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A defined_in row written for a mere identifier mention, before mentions
// became mentioned_in, stays fresh for 48 hours: the ClickHouse fallback walk
// must not follow it into the repository that only quotes the identity.
func TestEdgeHopsDropLegacyMentions(t *testing.T) {
	require.Contains(t, edgesOut, graphschema.LegacyMentionCond)
	require.Contains(t, edgesIn, graphschema.LegacyMentionCond)
}
