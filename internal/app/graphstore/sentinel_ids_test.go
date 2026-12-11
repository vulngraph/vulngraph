package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/correlate"
)

// seedSentinels creates nodes with these ids and types, and correlation rules
// point edges at correlate's; a drifted copy drops every such edge at load
// with no error.
func TestSentinelIDsMatchCorrelate(t *testing.T) {
	require.Equal(t, correlate.InternetNodeID, InternetNodeID)
	require.Equal(t, correlate.SecretWildcardID, secretWildcardID)
	require.Equal(t, correlate.SecretWildcardType, secretWildcardType)
}
