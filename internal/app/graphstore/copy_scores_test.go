package graphstore

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type cancelDuringCopyEdges struct {
	stubEdges
	cancel context.CancelFunc
	calls  *atomic.Int64
}

func (s cancelDuringCopyEdges) VerifyDepartedAssets(context.Context, []string) (map[string]bool, error) {
	// The first call verifies source liveness before BFS. The second is COPY
	// verifying its missing endpoints after native node loading.
	if s.calls.Add(1) == 2 {
		s.cancel()
	}
	return map[string]bool{}, nil
}

func TestScoredCopyLateCancellationKeepsPublishedGraph(t *testing.T) {
	ctx := context.Background()
	svc, err := Open("", 64, 0, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges := boostFixture(10)
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
	oldScores, oldDigest := svc.lastScores.Load(), svc.lastDigest.Load()
	oldRole := nodeScore(t, svc, NodeIamRole, "role-1")
	assets[0].Name = "changed topology"
	assets[0].RiskScore = 99
	edges = append(edges, asset.Edge{SrcID: "lb-1", SrcType: "load_balancer", DstID: "absent-role", DstType: "iam_role", EdgeType: "has_role"})
	buildCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var calls atomic.Int64
	err = svc.SyncFromSources(buildCtx, 0, stubAssets{assets}, cancelDuringCopyEdges{stubEdges{edges}, cancel, &calls}, stubSignals{})
	require.Equal(t, int64(2), calls.Load(), "cancellation must occur at COPY verification, after the source liveness check")
	require.ErrorIs(t, err, context.Canceled)
	require.Same(t, oldScores, svc.lastScores.Load())
	require.Same(t, oldDigest, svc.lastDigest.Load())
	require.Equal(t, oldRole, nodeScore(t, svc, NodeIamRole, "role-1"))
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
	require.Equal(t, int(referenceRiskScores(assets, edges)["role-1"]), nodeScore(t, svc, NodeIamRole, "role-1"))
}

func TestScoredCopyHonorsCancellationWithoutVerifier(t *testing.T) {
	// Snapshot restoration uses no departure verifier. The shared load contract
	// must reject cancellation there too, even though this loader waits for its
	// native calls to return and its replacement database remains private.
	_, conn := openTestDB(t)
	assets := []asset.Asset{{ID: "r", Type: "iam_role", RiskScore: 10}}
	_, err := bulkSyncCopy(cancelledContext(), conn, assets, nil, reachOverlay{}, nil, true, 2, nil, map[string]uint8{"r": 20})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, int64(1), countQuery(t, conn, "MATCH (n:IamRole {id:'r'}) WHERE n.score=20 RETURN count(n)"))
}

func TestCopyLoadsFinalRiskWithoutChangingInputs(t *testing.T) {
	assets := []asset.Asset{
		{ID: "a", Type: "load_balancer", RiskScore: 10},
		{ID: "r", Type: "iam_role", RiskScore: 20},
		{ID: "w", Type: "k8s_deployment", RiskScore: 30},
		{ID: "s", Type: "subnet", RiskScore: 40},
		{ID: "p", Type: "package", RiskScore: 50},
		{ID: "base", Type: "iam_role", RiskScore: 12},
		{ID: "a", Type: "iam_role", RiskScore: 99}, // first loaded label wins
	}
	before := append([]asset.Asset(nil), assets...)
	sigs := map[string]NodeSignals{"p": {MaxScore: 77}}
	boosted := map[string]uint8{"a": 11, "r": 22, "w": 33, "s": 44, "p": 55}
	digest, err := computeLoadDigest(assets, nil, reachOverlay{}, sigs, true)
	require.NoError(t, err)
	_, conn := openTestDB(t)
	_, err = bulkSyncCopy(context.Background(), conn, assets, nil, reachOverlay{}, sigs, true, 2, nil, boosted)
	require.NoError(t, err)
	for _, row := range []struct {
		label, id string
		score     int
	}{
		{NodeAsset, "a", 11}, {NodeIamRole, "r", 22}, {NodeK8sWorkload, "w", 33},
		{NodeSubnet, "s", 44}, {NodePackage, "p", 77}, {NodeIamRole, "base", 12},
	} {
		require.Equal(t, int64(1), countQuery(t, conn, fmt.Sprintf(
			"MATCH (n:%s {id:'%s'}) WHERE n.score=%d RETURN count(n)", row.label, row.id, row.score)))
	}
	require.Equal(t, int64(0), countQuery(t, conn, "MATCH (n:IamRole {id:'a'}) RETURN count(n)"))
	require.Equal(t, before, assets)
	after, err := computeLoadDigest(assets, nil, reachOverlay{}, sigs, true)
	require.NoError(t, err)
	require.Equal(t, digest, after, "the digest still describes unmodified base observations")
}

func TestScoredCopySentinelsMatchLegacy(t *testing.T) {
	ctx := context.Background()
	assets := []asset.Asset{
		{ID: InternetNodeID, Type: "internet", RiskScore: 10},
		{ID: secretWildcardID, Type: "secret_wildcard", RiskScore: 10},
		{ID: "neighbor", Type: "ec2_instance", RiskScore: 90},
	}
	edges := []asset.Edge{
		{SrcID: InternetNodeID, SrcType: "internet", DstID: "neighbor", DstType: "ec2_instance", EdgeType: "dns_points_to"},
		{SrcID: secretWildcardID, SrcType: "secret_wildcard", DstID: "neighbor", DstType: "ec2_instance", EdgeType: "dns_points_to"},
	}
	boosted := referenceRiskScores(assets, edges)
	for _, id := range []string{InternetNodeID, secretWildcardID} {
		require.Greater(t, boosted[id], uint8(10), "fixture must boost both supplied sentinels")
	}
	legacy, oldConn := openTestDB(t)
	_, err := bulkSyncCopy(ctx, oldConn, assets, edges, newReachOverlay(edges), nil, true, 2, nil, nil)
	require.NoError(t, err)
	oldConn.Close()
	_, applied, err := legacyPropagateRisk(ctx, legacy, assets, edges)
	require.NoError(t, err)
	require.True(t, applied)
	oldConn, err = legacy.newWriteConn()
	require.NoError(t, err)
	defer oldConn.Close()
	_, newConn := openTestDB(t)
	_, err = bulkSyncCopy(ctx, newConn, assets, edges, newReachOverlay(edges), nil, true, 2, nil, boosted)
	require.NoError(t, err)
	for _, id := range []string{InternetNodeID, secretWildcardID} {
		q := fmt.Sprintf("MATCH (n:Asset {id:'%s'}) WHERE n.score=%d RETURN count(n)", id, boosted[id])
		require.Equal(t, int64(1), countQuery(t, oldConn, q))
		require.Equal(t, int64(1), countQuery(t, newConn, q))
	}
	svc, err := Open("", 64, 0, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	for repeat := range 2 {
		require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
		for _, id := range []string{InternetNodeID, secretWildcardID} {
			require.Equal(t, int(boosted[id]), nodeScore(t, svc, NodeAsset, id))
		}
		if repeat == 1 {
			require.Equal(t, syncPathNoop, svc.LastSyncPath())
		}
	}
	assets[2].RiskScore = 30
	boosted = referenceRiskScores(assets, edges)
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
	require.Equal(t, syncPathSignals, svc.LastSyncPath())
	for _, id := range []string{InternetNodeID, secretWildcardID} {
		require.Equal(t, int(boosted[id]), nodeScore(t, svc, NodeAsset, id))
	}
}

func TestScoredCopySentinelLabelRouting(t *testing.T) {
	for _, id := range []string{InternetNodeID, secretWildcardID} {
		for _, tc := range []struct {
			name        string
			types       []string
			boost, want uint8
		}{
			{"absent", nil, 70, 0},
			{"asset", []string{"load_balancer"}, 70, 70},
			{"other_risk_label", []string{"iam_role"}, 70, 0},
			{"package", []string{"package"}, 70, 0},
			{"package_then_asset", []string{"package", "load_balancer"}, 70, 70},
			{"asset_then_package", []string{"load_balancer", "package"}, 70, 70},
			{"role_then_asset", []string{"iam_role", "load_balancer"}, 70, 0},
			{"unboosted", []string{"load_balancer"}, 0, 0},
		} {
			t.Run(id+"/"+tc.name, func(t *testing.T) {
				var assets []asset.Asset
				for _, typ := range tc.types {
					assets = append(assets, asset.Asset{ID: id, Type: typ, RiskScore: 10})
				}
				boosted := map[string]uint8{}
				if tc.boost > 0 {
					boosted[id] = tc.boost
				}
				_, oldConn := openTestDB(t)
				_, err := bulkSyncCopy(context.Background(), oldConn, assets, nil, reachOverlay{}, nil, true, 2, nil, nil)
				require.NoError(t, err)
				rows, _, err := scoreRowsByLabel(assets, func(id string) (int32, bool) {
					score, ok := boosted[id]
					return int32(score), ok
				}, 0)
				require.NoError(t, err)
				for label, batch := range rows {
					_, err = unwindInsert(oldConn, setColumnsQuery(label, scoreCols), batch)
					require.NoError(t, err)
				}
				_, newConn := openTestDB(t)
				_, err = bulkSyncCopy(context.Background(), newConn, assets, nil, reachOverlay{}, nil, true, 2, nil, boosted)
				require.NoError(t, err)
				q := fmt.Sprintf("MATCH (n:Asset {id:'%s'}) WHERE n.score=%d RETURN count(n)", id, tc.want)
				require.Equal(t, int64(1), countQuery(t, oldConn, q))
				require.Equal(t, int64(1), countQuery(t, newConn, q))
			})
		}
	}
}
