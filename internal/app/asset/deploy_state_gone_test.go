package asset

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A connector that is down ages every one of its clusters together. None of
// them is "gone" then: the live, uninventoried cluster stays in the gap.
func TestBuildWorkloadInventory_DeadConnectorDoesNotHideALiveCluster(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	seen := now.Add(-inventoryGoneAfter - 48*time.Hour)
	byType := map[string][]Asset{
		"ecs_cluster": {{ID: "ecs", Type: "ecs_cluster", LastSeen: now, Metadata: map[string]string{"standalone_tasks": "0"}}},
		"eks_cluster": {{ID: "eks", Type: "eks_cluster", LastSeen: seen}},
	}
	inv := BuildWorkloadInventory(byType, now, map[string]time.Time{"eks_cluster": seen}, nil, false)
	require.Len(t, inv.Unread, 1)
	require.False(t, inv.Complete())

	// The same cluster is gone once its type has been seen since, or it is proven deleted.
	inv = BuildWorkloadInventory(byType, now, map[string]time.Time{"eks_cluster": now}, nil, false)
	require.Empty(t, inv.Unread)
	inv = BuildWorkloadInventory(byType, now, map[string]time.Time{"eks_cluster": seen}, map[string]bool{"eks": true}, false)
	require.Empty(t, inv.Unread)
}
