package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// seedSentinels creates nodes with these ids and types, and correlation rules
// point edges at correlate's; a drifted copy drops every such edge at load
// with no error.
func TestSentinelIDsMatchCorrelate(t *testing.T) {
	require.Equal(t, correlate.InternetNodeID, InternetNodeID)
	require.Equal(t, correlate.SecretWildcardID, secretWildcardID)
	require.Equal(t, correlate.SecretWildcardType, secretWildcardType)
}

// Every seeded sentinel is one graphschema.IsSentinelNode names by id, so a
// traversal stops at it even when no node type came with the endpoint.
func TestSeededSentinelsAreSchemaSentinels(t *testing.T) {
	for _, id := range append([]string{InternetNodeID, secretWildcardID}, dataClassSentinelIDs...) {
		require.True(t, graphschema.IsSentinelNode(id, ""), id)
	}
}
