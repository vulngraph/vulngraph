package connector

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// GET /api/connectors gives an enabled AWS connector the account it reads, as
// list_connectors does; one whose account cannot be resolved says so rather
// than leaving the field out as if it read none.
func TestListResponses_AccountOfEachAWSConnector(t *testing.T) {
	cs := []Connector{
		{ID: "a", Type: TypeAWS, Enabled: true},
		{ID: "b", Type: TypeAWS, Enabled: true},
		{ID: "g", Type: TypeGitHub, Enabled: true},
	}
	out := ListResponses(cs, nil, nil, map[string]string{"a": "111111111111"}, nil)
	require.Equal(t, "111111111111", out[0].AccountID)
	require.False(t, out[0].AccountUnknown)
	require.Empty(t, out[1].AccountID)
	require.True(t, out[1].AccountUnknown, "an enabled AWS connector with no account resolved is unknown")
	require.False(t, out[2].AccountUnknown, "a GitHub connector reads no AWS account")

	failed := ListResponses(cs, nil, nil, map[string]string{"a": "111111111111"}, errors.New("db down"))
	require.Empty(t, failed[0].AccountID)
	require.True(t, failed[0].AccountUnknown, "a failed lookup is unknown, never a resolved account")
}
