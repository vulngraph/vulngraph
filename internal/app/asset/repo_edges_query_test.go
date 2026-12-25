package asset

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The dependents read is the one capped edge read: a security group in front
// of a fleet returned every member edge on every finding read. The cap once
// landed on EdgesOutBatch instead, silently cutting the image, package and
// location reads that need every edge.
func TestEdgeReadCaps(t *testing.T) {
	into := edgesIntoTypesQuery("?")
	require.Contains(t, into, fmt.Sprintf("LIMIT %d", graphschema.MaxDependentEdges+1))
	require.Contains(t, into, "ORDER BY src_id, edge_type")
	require.NotContains(t, edgesOutBatchQuery("?"), "LIMIT", "EdgesOutBatch's callers read every edge")
}

// A defined_in row written for a mere identifier mention, before mentions
// became mentioned_in, stays fresh for 48 hours: the graph engine load and the
// owner filter's candidates leave it out, as the owner resolver does.
func TestDefinedInReadersDropLegacyMentions(t *testing.T) {
	require.Contains(t, criticalEdgesQ, graphschema.LegacyMentionCond)
	require.Contains(t, ownerDeclaredIDs, graphschema.LegacyMentionCond)
}
