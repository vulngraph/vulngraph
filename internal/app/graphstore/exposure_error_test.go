package graphstore

import (
	"testing"

	"github.com/vulngraph/vulngraph/internal/app/asset"

	"github.com/stretchr/testify/require"
)

func TestExposureQueryFailureCannotMeanNotExposed(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	exposed, err := svc.IsExposedEdge(t.Context(), "missing")
	require.NoError(t, err, "an observed empty edge set is valid")
	require.False(t, exposed)
	visible := asset.Asset{ID: "visible", Type: "load_balancer", Provider: "aws"}
	edge := asset.Edge{SrcID: "visible", SrcType: "load_balancer", DstID: InternetNodeID, DstType: "internet", EdgeType: "exposed_to_internet"}
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{[]asset.Asset{visible}}, stubEdges{[]asset.Edge{edge}}, stubSignals{}))
	exposed, err = svc.IsExposedEdge(t.Context(), "visible")
	require.NoError(t, err)
	require.True(t, exposed)
	injectFaults(t, svc).failQuery = "ExposedToInternet"
	_, err = svc.IsExposedEdge(t.Context(), "missing")
	require.Error(t, err, "an unavailable relation is not an observed absence of exposure")
}
