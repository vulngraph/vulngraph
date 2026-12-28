package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRowResponse_IssueCountIsExactWhenKeysAreCapped(t *testing.T) {
	r := rowResponse(ListedAsset{Top: &TopFinding{Issues: 600, IssuesCapped: true}}, nil)
	require.Equal(t, 600, r.Why.Issues)
	require.False(t, r.Why.IssuesAtLeast)
}
