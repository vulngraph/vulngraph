package chat

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// list_connectors hands the model the regions a connector does not read, so
// an answer about its cloud never reads as covering them.
func TestConnInfo_CarriesTheCoverageGap(t *testing.T) {
	raw, err := json.Marshal(ConnInfo{ID: "c1", Name: "aws-staging", Type: "aws", OK: true,
		ExcludedRegions: []string{"ap-east-1"}, UnreachableRegions: []string{"me-south-1"}})
	require.NoError(t, err)
	require.JSONEq(t, `{"id":"c1","name":"aws-staging","type":"aws","ok":true,
		"excluded_regions":["ap-east-1"],"unreachable_regions":["me-south-1"]}`, string(raw))
}
