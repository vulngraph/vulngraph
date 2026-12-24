package asset

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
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
			WorkloadInventory{Sources: 2, Unread: []UnreadRuntime{{ID: "eks"}}}, DeployUnknown},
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

func (f *fakeRepo) ListRuntimeAssets(_ context.Context, limit int) ([]Asset, bool, error) {
	var out []Asset
	for _, a := range f.assets {
		if slices.Contains(runtimeTypes, a.Type) || (a.Type == lambdaType && a.Metadata["package_type"] != "Zip") {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out[:min(len(out), limit)], len(out) > limit, nil
}

func TestBuildWorkloadInventory(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fresh, lapsed := now.Add(-time.Hour), now.Add(-graphschema.EdgeFreshnessWindow-time.Hour)
	gonelong := now.Add(-inventoryGoneAfter - 24*time.Hour)
	eks := func(id, issuer string, seen time.Time) Asset {
		return Asset{ID: id, Name: id, Type: "eks_cluster", AccountID: "111111111111", Region: "eu-west-1", LastSeen: seen,
			Metadata: map[string]string{"oidc_issuer": issuer}}
	}
	k8s := func(issuer, cloudID string, seen time.Time) Asset {
		return Asset{ID: "c/cluster", Type: "k8s_cluster", LastSeen: seen,
			Metadata: map[string]string{"oidc_issuer": issuer, "cloud_cluster_id": cloudID}}
	}
	ecs := func(id string, seen time.Time, standalone string) Asset {
		a := Asset{ID: id, Type: "ecs_cluster", LastSeen: seen, Metadata: map[string]string{}}
		if standalone != "" {
			a.Metadata["standalone_tasks"] = standalone
		}
		return a
	}
	const issuer = "https://oidc.eks.eu-west-1.amazonaws.com/id/ABC"
	tests := []struct {
		name        string
		byType      map[string][]Asset
		deleted     map[string]bool
		truncated   bool
		wantSources int
		wantUnread  []string
		wantFull    bool
	}{
		{"only an ECS cluster with no standalone tasks", map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}}, nil, false, 1, nil, true},
		{"ECS cluster running images not read (no standalone_tasks key)", map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "")}}, nil, false, 0, []string{"ecs"}, false},
		{"ECS cluster with standalone tasks", map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "3")}}, nil, false, 0, []string{"ecs"}, false},
		{"ECS cluster unseen past the edge window cannot vouch", map[string][]Asset{"ecs_cluster": {ecs("ecs", lapsed, "0")}}, nil, false, 0, []string{"ecs"}, false},
		{"EKS cluster, no Kubernetes connector", map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "eks_cluster": {eks("eks-a", issuer, fresh)}}, nil, false, 1, []string{"eks-a"}, false},
		{"EKS cluster read by a Kubernetes connector on its issuer",
			map[string][]Asset{"eks_cluster": {eks("eks-a", issuer, fresh)}, "k8s_cluster": {k8s("oidc.eks.eu-west-1.amazonaws.com/id/abc/", "", fresh)}}, nil, false, 1, nil, true},
		{"a Kubernetes connector for a different cluster does not cover it",
			map[string][]Asset{"eks_cluster": {eks("eks-a", issuer, fresh)}, "k8s_cluster": {k8s("https://oidc.eks.eu-west-1.amazonaws.com/id/OTHER", "", fresh)}}, nil, false, 1, []string{"eks-a"}, false},
		{"an EKS cluster with no issuer cannot be matched",
			map[string][]Asset{"eks_cluster": {eks("eks-a", "", fresh)}, "k8s_cluster": {k8s("", "", fresh)}}, nil, false, 1, []string{"eks-a"}, false},
		{"GKE cluster matched on its cloud id",
			map[string][]Asset{"gke_cluster": {{ID: "p/gke/loc/c", Type: "gke_cluster", LastSeen: fresh}}, "k8s_cluster": {k8s("", "p/gke/loc/c", fresh)}}, nil, false, 1, nil, true},
		{"an AKS cluster is never matched to a connector",
			map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "azure_aks_cluster": {{ID: "aks", Type: "azure_aks_cluster", LastSeen: fresh}}}, nil, false, 1, []string{"aks"}, false},
		{"an image-packaged Lambda function is an unread runtime",
			map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "lambda_function": {{ID: "fn", Type: "lambda_function", LastSeen: fresh}}}, nil, false, 1, []string{"fn"}, false},
		{"a cluster long unseen next to a live peer is gone",
			map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "eks_cluster": {eks("gone", issuer, gonelong)}}, nil, false, 1, nil, true},
		{"a deleted cluster with a deletion proof is gone",
			map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "eks_cluster": {eks("gone", issuer, lapsed)}}, map[string]bool{"gone": true}, false, 1, nil, true},
		{"a cluster merely behind a stale connector stays unread",
			map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "eks_cluster": {eks("eks-a", issuer, lapsed)}}, nil, false, 1, []string{"eks-a"}, false},
		{"a dead connector no longer vouches for the cluster, and is itself unread",
			map[string][]Asset{"eks_cluster": {eks("eks-a", issuer, fresh)}, "k8s_cluster": {k8s(issuer, "", lapsed)}}, nil, false, 0, []string{"c/cluster", "eks-a"}, false},
		{"a long-dead connector next to a live peer is gone",
			map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "k8s_cluster": {k8s(issuer, "", gonelong)}}, nil, false, 1, nil, true},
		{"a stale Cloud Run service cannot vouch and stays unread",
			map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "cloudrun_service": {{ID: "run", Type: "cloudrun_service", LastSeen: lapsed}}}, nil, false, 1, []string{"run"}, false},
		{"a fresh Cloud Run service is a source",
			map[string][]Asset{"cloudrun_service": {{ID: "run", Type: "cloudrun_service", LastSeen: fresh}}}, nil, false, 1, nil, true},
		{"a deleted Cloud Run service is ignored",
			map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}, "cloudrun_service": {{ID: "run", Type: "cloudrun_service", LastSeen: lapsed}}}, map[string]bool{"run": true}, false, 1, nil, true},
		{"a read cut at its cap is incomplete", map[string][]Asset{"ecs_cluster": {ecs("ecs", fresh, "0")}}, nil, true, 1, nil, false},
		{"empty estate observes nothing", map[string][]Asset{}, nil, false, 0, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Every scope has a live peer: the newest sighting of each is now.
			hw := map[RuntimeScope]time.Time{}
			for _, as := range tc.byType {
				for _, a := range as {
					hw[ScopeOf(a)] = now
				}
			}
			inv := BuildWorkloadInventory(tc.byType, now, hw, tc.deleted, tc.truncated)
			require.Equal(t, tc.wantSources, inv.Sources)
			var unread []string
			for _, c := range inv.Unread {
				unread = append(unread, c.ID)
			}
			require.Equal(t, tc.wantUnread, unread)
			require.Equal(t, tc.wantFull, inv.Complete())
			require.Equal(t, tc.wantFull, inv.Gap() == "", "Gap is empty exactly when coverage is complete")
		})
	}
}

func TestWorkloadInventory_GapNamesTheCause(t *testing.T) {
	require.Contains(t, WorkloadInventory{Sources: 1, Unread: []UnreadRuntime{{Type: "eks_cluster"}, {Type: "lambda_function"}, {Type: "eks_cluster"}}}.Gap(),
		"3 container runtimes have no workload inventory (2 EKS clusters, 1 Lambda function)")
	require.Contains(t, WorkloadInventory{}.Gap(), "no workload inventory source exists")
	require.Contains(t, WorkloadInventory{Sources: 1, Truncated: true}.Gap(), "cut short")
}

func TestService_WorkloadInventory(t *testing.T) {
	repo := newFakeRepo()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, repo.UpsertAssets(context.Background(), []Asset{
		{ID: "ecs", Type: "ecs_cluster", LastSeen: now, Metadata: map[string]string{"standalone_tasks": "0"}},
		{ID: "arn:eks", Type: "eks_cluster", LastSeen: now, Metadata: map[string]string{"oidc_issuer": "https://x/id/1"}},
		{ID: "fn-zip", Type: "lambda_function", LastSeen: now, Metadata: map[string]string{"package_type": "Zip"}},
	}))
	svc := NewService(repo)
	clock := now
	svc.now = func() time.Time { return clock }

	inv, err := svc.WorkloadInventory(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, inv.Sources)
	require.Len(t, inv.Unread, 1, "a zip Lambda function is not a container runtime")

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

type failingListRepo struct {
	*fakeRepo
	calls int
}

func (f *failingListRepo) ListRuntimeAssets(context.Context, int) ([]Asset, bool, error) {
	f.calls++
	return nil, false, errors.New("ch down")
}

func TestService_WorkloadInventory_ReadFailureIsAnErrorAndIsRememberedBriefly(t *testing.T) {
	repo := &failingListRepo{fakeRepo: newFakeRepo()}
	svc := NewService(repo)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	inv, err := svc.WorkloadInventory(context.Background())
	require.Error(t, err, "a failed read must not read as an estate with nothing to inventory")
	require.False(t, inv.Complete())
	_, err = svc.WorkloadInventory(context.Background())
	require.Error(t, err)
	require.Equal(t, 1, repo.calls, "an outage must not make every caller retry the read")

	now = now.Add(inventoryFailureTTL + time.Second)
	_, err = svc.WorkloadInventory(context.Background())
	require.Error(t, err)
	require.Equal(t, 2, repo.calls)
}

func TestService_WorkloadInventory_TruncatedReadIsIncomplete(t *testing.T) {
	repo := newFakeRepo()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := range inventoryLimit + 1 {
		repo.assets[fmt.Sprint("ecs-", i)] = Asset{ID: fmt.Sprint("ecs-", i), Type: "ecs_cluster", LastSeen: now, Metadata: map[string]string{"standalone_tasks": "0"}}
	}
	svc := NewService(repo)
	svc.now = func() time.Time { return now }
	inv, err := svc.WorkloadInventory(context.Background())
	require.NoError(t, err)
	require.True(t, inv.Truncated)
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
