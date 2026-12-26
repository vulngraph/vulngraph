package asset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every read the "none" answer rests on must see rows acknowledged on another
// replica, or on ClickHouse Cloud it can see the marker and miss the edge.
func TestExposureNoneReadsSeeTheirOwnWrites(t *testing.T) {
	for name, query := range map[string]string{
		"exposure edges": outgoingExposureEdges,
		"sweep marker":   latestSweep,
		"row write time": assetWrittenAt,
		// The batched reads ExposureAssessByIDs answers a page of workloads with.
		"exposure edges, batched":  exposureEdgesBatchQuery("?"),
		"row write times, batched": assetsWrittenAt,
	} {
		require.True(t, strings.HasSuffix(query, readOwnWrites), name)
	}
	require.Contains(t, readOwnWrites, "select_sequential_consistency=1")
}
