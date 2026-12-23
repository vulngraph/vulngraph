package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func TestClassifyDeploy(t *testing.T) {
	complete := WorkloadInventory{Sources: 2}
	tests := []struct {
		name string
		ev   DeployEvidence
		inv  WorkloadInventory
		want DeployState
	}{
		{"running wins over any coverage gap", DeployEvidence{Lineage: true, Running: true}, WorkloadInventory{}, DeployDeployed},
		{"image, no runner, every runtime inventoried", DeployEvidence{Lineage: true, ImageLineage: true}, complete, DeployAbsent},
		{"image, no runner, a cluster is unread", DeployEvidence{Lineage: true, ImageLineage: true},
			WorkloadInventory{Sources: 2, Unread: []UnreadCluster{{ID: "eks"}}}, DeployUnknown},
		{"image, no runner, nothing inventories anything", DeployEvidence{Lineage: true, ImageLineage: true}, WorkloadInventory{}, DeployUnknown},
		{"truncated walk is a sample", DeployEvidence{Lineage: true, ImageLineage: true, Truncated: true}, complete, DeployUnknown},
		{"no image to look for", DeployEvidence{Lineage: true}, complete, DeployUnknown},
		{"no lineage at all", DeployEvidence{}, complete, DeployUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, ClassifyDeploy(tc.ev, tc.inv))
		})
	}
}

func TestBuildWorkloadInventory(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fresh, old := now.Add(-time.Hour), now.Add(-inventoryFreshness-time.Hour)
	eks := func(id, issuer string, seen time.Time) Asset {
		return Asset{ID: id, Name: id, Type: "eks_cluster", AccountID: "111111111111", Region: "eu-west-1", LastSeen: seen,
			Metadata: map[string]string{"oidc_issuer": issuer}}
	}
	k8s := func(issuer, cloudID string, seen time.Time) Asset {
		return Asset{ID: "c/cluster", Type: "k8s_cluster", LastSeen: seen,
			Metadata: map[string]string{"oidc_issuer": issuer, "cloud_cluster_id": cloudID}}
	}
	ecs := Asset{ID: "ecs", Type: "ecs_cluster", LastSeen: fresh}
	const issuer = "https://oidc.eks.eu-west-1.amazonaws.com/id/ABC"

	tests := []struct {
		name         string
		byType       map[string][]Asset
		wantSources  int
		wantUnread   []string
		wantComplete bool
	}{
		{"only an inventoried ECS cluster", map[string][]Asset{"ecs_cluster": {ecs}}, 1, nil, true},
		{"EKS cluster, no Kubernetes connector", map[string][]Asset{"ecs_cluster": {ecs}, "eks_cluster": {eks("eks-a", issuer, fresh)}}, 1, []string{"eks-a"}, false},
		{"EKS cluster read by a Kubernetes connector on its issuer",
			map[string][]Asset{"eks_cluster": {eks("eks-a", issuer, fresh)}, "k8s_cluster": {k8s("oidc.eks.eu-west-1.amazonaws.com/id/abc/", "", fresh)}}, 1, nil, true},
		{"a Kubernetes connector for a different cluster does not cover it",
			map[string][]Asset{"eks_cluster": {eks("eks-a", issuer, fresh)}, "k8s_cluster": {k8s("https://oidc.eks.eu-west-1.amazonaws.com/id/OTHER", "", fresh)}}, 1, []string{"eks-a"}, false},
		{"an EKS cluster with no issuer cannot be matched",
			map[string][]Asset{"eks_cluster": {eks("eks-a", "", fresh)}, "k8s_cluster": {k8s("", "", fresh)}}, 1, []string{"eks-a"}, false},
		{"GKE cluster matched on its cloud id",
			map[string][]Asset{"gke_cluster": {{ID: "p/gke/loc/c", Type: "gke_cluster", LastSeen: fresh}}, "k8s_cluster": {k8s("", "p/gke/loc/c", fresh)}}, 1, nil, true},
		{"a deleted cluster (long unseen) does not block absence",
			map[string][]Asset{"ecs_cluster": {ecs}, "eks_cluster": {eks("gone", issuer, old)}}, 1, nil, true},
		{"a dead connector no longer vouches for the cluster",
			map[string][]Asset{"eks_cluster": {eks("eks-a", issuer, fresh)}, "k8s_cluster": {k8s(issuer, "", old)}}, 0, []string{"eks-a"}, false},
		{"empty estate observes nothing", map[string][]Asset{}, 0, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inv := BuildWorkloadInventory(tc.byType, now)
			require.Equal(t, tc.wantSources, inv.Sources)
			var unread []string
			for _, c := range inv.Unread {
				unread = append(unread, c.ID)
			}
			require.Equal(t, tc.wantUnread, unread)
			require.Equal(t, tc.wantComplete, inv.Complete())
			require.Equal(t, tc.wantComplete, inv.Gap() == "", "Gap is empty exactly when coverage is complete")
		})
	}
}

func TestWorkloadInventory_GapNamesTheCause(t *testing.T) {
	require.Contains(t, WorkloadInventory{Sources: 1, Unread: []UnreadCluster{{ID: "a"}, {ID: "b"}}}.Gap(), "2 managed Kubernetes clusters have no workload inventory")
	require.Contains(t, WorkloadInventory{}.Gap(), "no workload inventory source exists")
}

func TestService_WorkloadInventory(t *testing.T) {
	repo := newFakeRepo()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, repo.UpsertAssets(context.Background(), []Asset{
		{ID: "ecs", Type: "ecs_cluster", LastSeen: now},
		{ID: "arn:eks", Type: "eks_cluster", LastSeen: now, Metadata: map[string]string{"oidc_issuer": "https://x/id/1"}},
	}))
	svc := NewService(repo)
	clock := now
	svc.now = func() time.Time { return clock }

	inv, err := svc.WorkloadInventory(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, inv.Sources)
	require.Len(t, inv.Unread, 1)

	// Within the cache window a newly connected Kubernetes connector is not yet seen.
	require.NoError(t, repo.UpsertAssets(context.Background(), []Asset{
		{ID: "c/cluster", Type: "k8s_cluster", LastSeen: now, Metadata: map[string]string{"oidc_issuer": "https://x/id/1"}},
	}))
	cached, err := svc.WorkloadInventory(context.Background())
	require.NoError(t, err)
	require.Len(t, cached.Unread, 1)

	clock = now.Add(inventoryCacheTTL + time.Second)
	refreshed, err := svc.WorkloadInventory(context.Background())
	require.NoError(t, err)
	require.Empty(t, refreshed.Unread)
	require.True(t, refreshed.Complete())
}

type failingListRepo struct{ *fakeRepo }

func (failingListRepo) ListByType(context.Context, string, int) ([]Asset, error) {
	return nil, errors.New("ch down")
}

func TestService_WorkloadInventory_ReadFailureIsAnError(t *testing.T) {
	svc := NewService(failingListRepo{newFakeRepo()})
	inv, err := svc.WorkloadInventory(context.Background())
	require.Error(t, err, "a failed read must not read as an estate with nothing to inventory")
	require.False(t, inv.Complete())
}

type scriptedSources struct {
	edges     []Edge
	truncated bool
	err       error
	gotIDs    []string
	gotLimit  int
}

func (s *scriptedSources) LineageSources(_ context.Context, ids []string, edgeType string, limit int) ([]Edge, bool, error) {
	s.gotIDs, s.gotLimit = ids, limit
	return s.edges, s.truncated, s.err
}

func TestImageRunnersOf(t *testing.T) {
	ctx := context.Background()
	r := &scriptedSources{edges: []Edge{
		{SrcID: "pod-1", SrcType: "k8s_pod"}, {SrcID: "pod-1", SrcType: "k8s_pod"}, {SrcID: "svc", SrcType: "ecs_service"}, {SrcID: ""},
	}}
	got, err := ImageRunnersOf(ctx, r, []string{"a", "b", "c"}, 2, 50)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, r.gotIDs, "images past the cap are not read")
	require.Equal(t, 50, r.gotLimit)
	require.True(t, got.Truncated, "dropping images makes a missing runner a sample")
	require.Equal(t, []Edge{{SrcID: "pod-1", SrcType: "k8s_pod"}, {SrcID: "svc", SrcType: "ecs_service"}}, got.Workloads)

	got, err = ImageRunnersOf(ctx, &scriptedSources{truncated: true}, []string{"a"}, 2, 50)
	require.NoError(t, err)
	require.True(t, got.Truncated)

	_, err = ImageRunnersOf(ctx, &scriptedSources{err: errors.New("boom")}, []string{"a"}, 2, 50)
	require.Error(t, err)
}

// Stale runs_image edges must not count as a running workload: the lineage
// reads the deploy state rests on all apply the edge freshness window.
func TestLineageReadsApplyEdgeFreshness(t *testing.T) {
	require.Contains(t, lineageSources, graphschema.EdgeFreshnessCond)
	require.Contains(t, lineageTargets, graphschema.EdgeFreshnessCond)
}
