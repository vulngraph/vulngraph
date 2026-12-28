package invariants

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFindingClustersDeclaresTruncation(t *testing.T) {
	b, err := os.ReadFile("../../openapi/domains/finding.yaml")
	require.NoError(t, err)
	_, rest, ok := strings.Cut(string(b), "    FindingClusters:\n")
	require.True(t, ok)
	section, _, ok := strings.Cut(rest, "    FindingCluster:\n")
	require.True(t, ok)
	require.Contains(t, section, "required: [items, truncated, total_checks]")
	require.Contains(t, section, "truncated: { type: boolean")
	require.Contains(t, section, "total_checks: { type: integer")
}
