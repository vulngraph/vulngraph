package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/correlate"
)

// The sentinels seeded here are the ids correlation rules point edges at; a
// drifted copy drops every such edge at load with no error.
func TestSentinelIDsMatchCorrelate(t *testing.T) {
	require.Equal(t, correlate.InternetNodeID, InternetNodeID)
	require.Equal(t, correlate.SecretWildcardID, secretWildcardID)
}
