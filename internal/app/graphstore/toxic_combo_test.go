package graphstore

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func exposedEdge(id, typ string) asset.Edge {
	return asset.Edge{SrcID: id, SrcType: typ, DstID: InternetNodeID, DstType: "internet", EdgeType: "exposed_to_internet"}
}

func runsAsEdge(src, srcType, dst, dstType, edgeType string) asset.Edge {
	return asset.Edge{SrcID: src, SrcType: srcType, DstID: dst, DstType: dstType, EdgeType: edgeType}
}

// toxicByID projects buildNodeRows' toxic_combo column for every signal-carrying row.
func toxicByID(assets []asset.Asset, edges []asset.Edge, sigs map[string]NodeSignals) map[string]int32 {
	out := map[string]int32{}
	for _, rows := range buildNodeRows(assets, edges, sigs, true) {
		for _, r := range rows {
			if v, ok := r["toxic_combo"]; ok {
				out[r["id"].(string)] = v.(int32)
			}
		}
	}
	return out
}

// TestToxicCombo_JoinsReachableWorkloadToItsIdentity pins the rule: toxic_combo
// = 1 exactly on a workload within toxicMaxHops of the internet that executes as
// an identity with privesc_count > 0. Before the fix it was `exposed &&
// privesc_count > 0` on one node, which no node ever satisfied (privesc lands on
// principals, exposure never does). The producer-shaped chains (ingress →
// service → pod, load balancer → ECS service) are the cases that matter: the
// workload that runs as a role is never the directly exposed node.
func TestToxicCombo_JoinsReachableWorkloadToItsIdentity(t *testing.T) {
	lb := asset.Asset{ID: "lb", Type: "load_balancer", RiskScore: 10}
	inst := asset.Asset{ID: "inst", Type: "ec2_instance", RiskScore: 10}
	pod := asset.Asset{ID: "pod", Type: "k8s_pod", RiskScore: 10}
	sa := asset.Asset{ID: "sa", Type: "k8s_service_account", RiskScore: 10}
	role := asset.Asset{ID: "role", Type: "iam_role", RiskScore: 10}
	role2 := asset.Asset{ID: "role2", Type: "iam_role", RiskScore: 10}
	ing := asset.Asset{ID: "ing", Type: "k8s_ingress", RiskScore: 10}
	svc := asset.Asset{ID: "svc", Type: "k8s_service", RiskScore: 10}
	ecs := asset.Asset{ID: "ecs", Type: "ecs_service", RiskScore: 10}
	vm := asset.Asset{ID: "vm", Type: "ec2_instance", RiskScore: 10}
	privesc := NodeSignals{PrivescCount: 2}

	cases := []struct {
		name   string
		assets []asset.Asset
		edges  []asset.Edge
		sigs   map[string]NodeSignals
		want   map[string]int32
	}{
		{
			name:   "exposed instance whose role has privesc",
			assets: []asset.Asset{inst, role},
			edges:  []asset.Edge{exposedEdge("inst", "ec2_instance"), runsAsEdge("inst", "ec2_instance", "role", "iam_role", "has_role")},
			sigs:   map[string]NodeSignals{"role": privesc},
			want:   map[string]int32{"inst": 1, "role": 0},
		},
		{
			name:   "exposed instance whose role has no privesc",
			assets: []asset.Asset{inst, role},
			edges:  []asset.Edge{exposedEdge("inst", "ec2_instance"), runsAsEdge("inst", "ec2_instance", "role", "iam_role", "executes_as")},
			sigs:   map[string]NodeSignals{"role": {MaxScore: 80}},
			want:   map[string]int32{"inst": 0, "role": 0},
		},
		{
			name:   "unreachable instance whose role has privesc",
			assets: []asset.Asset{inst, role},
			edges:  []asset.Edge{runsAsEdge("inst", "ec2_instance", "role", "iam_role", "executes_as")},
			sigs:   map[string]NodeSignals{"role": privesc},
			want:   map[string]int32{"inst": 0, "role": 0},
		},
		{
			name:   "ingress → service → pod (hop 2) running as a role with privesc",
			assets: []asset.Asset{ing, svc, pod, role},
			edges: []asset.Edge{
				exposedEdge("ing", "k8s_ingress"),
				runsAsEdge("ing", "k8s_ingress", "svc", "k8s_service", "routes_to"),
				runsAsEdge("svc", "k8s_service", "pod", "k8s_pod", "targets"),
				runsAsEdge("pod", "k8s_pod", "role", "iam_role", "executes_as"),
			},
			sigs: map[string]NodeSignals{"role": privesc},
			want: map[string]int32{"ing": 0, "svc": 0, "pod": 1, "role": 0},
		},
		{
			name:   "ingress → service → pod → service account → role (IRSA/WIF)",
			assets: []asset.Asset{ing, svc, pod, sa, role},
			edges: []asset.Edge{
				exposedEdge("ing", "k8s_ingress"),
				runsAsEdge("ing", "k8s_ingress", "svc", "k8s_service", "routes_to"),
				runsAsEdge("svc", "k8s_service", "pod", "k8s_pod", "targets"),
				runsAsEdge("pod", "k8s_pod", "sa", "k8s_service_account", "executes_as"),
				runsAsEdge("sa", "k8s_service_account", "role", "iam_role", "executes_as"),
			},
			sigs: map[string]NodeSignals{"role": privesc},
			want: map[string]int32{"ing": 0, "svc": 0, "pod": 1, "sa": 0, "role": 0},
		},
		{
			name:   "load balancer → ECS service (hop 1) running as a role with privesc",
			assets: []asset.Asset{lb, ecs, role},
			edges: []asset.Edge{
				exposedEdge("lb", "load_balancer"),
				runsAsEdge("lb", "load_balancer", "ecs", "ecs_service", "routes_to"),
				runsAsEdge("ecs", "ecs_service", "role", "iam_role", "executes_as"),
			},
			sigs: map[string]NodeSignals{"role": privesc},
			want: map[string]int32{"lb": 0, "ecs": 1, "role": 0},
		},
		{
			name:   "three hops out is past the bound",
			assets: []asset.Asset{ing, svc, pod, vm, role},
			edges: []asset.Edge{
				exposedEdge("ing", "k8s_ingress"),
				runsAsEdge("ing", "k8s_ingress", "svc", "k8s_service", "routes_to"),
				runsAsEdge("svc", "k8s_service", "pod", "k8s_pod", "targets"),
				runsAsEdge("pod", "k8s_pod", "vm", "ec2_instance", "routes_to"),
				runsAsEdge("vm", "ec2_instance", "role", "iam_role", "has_role"),
			},
			sigs: map[string]NodeSignals{"role": privesc},
			want: map[string]int32{"ing": 0, "svc": 0, "pod": 0, "vm": 0, "role": 0},
		},
		{
			name:   "possible-tier exposure counts at hop 1",
			assets: []asset.Asset{inst, role},
			edges: []asset.Edge{
				{SrcID: "inst", SrcType: "ec2_instance", DstID: InternetNodeID, EdgeType: "exposed_to_internet",
					Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}},
				runsAsEdge("inst", "ec2_instance", "role", "iam_role", "executes_as"),
			},
			sigs: map[string]NodeSignals{"role": privesc},
			want: map[string]int32{"inst": 1, "role": 0},
		},
		{
			name:   "identity with privesc and a (dropped) exposure edge",
			assets: []asset.Asset{role},
			edges:  []asset.Edge{exposedEdge("role", "iam_role")},
			sigs:   map[string]NodeSignals{"role": privesc},
			want:   map[string]int32{"role": 0},
		},
		{
			name:   "own privesc on the workload is not its identity's",
			assets: []asset.Asset{inst},
			edges:  []asset.Edge{exposedEdge("inst", "ec2_instance")},
			sigs:   map[string]NodeSignals{"inst": privesc},
			want:   map[string]int32{"inst": 0},
		},
		{
			name:   "k8s pod via its service account to a role with privesc",
			assets: []asset.Asset{pod, sa, role},
			edges: []asset.Edge{
				exposedEdge("pod", "k8s_pod"),
				runsAsEdge("pod", "k8s_pod", "sa", "k8s_service_account", "executes_as"),
				runsAsEdge("sa", "k8s_service_account", "role", "iam_role", "executes_as"),
			},
			sigs: map[string]NodeSignals{"role": privesc},
			want: map[string]int32{"pod": 1, "sa": 0, "role": 0},
		},
		{
			name:   "k8s pod whose service account itself has privesc",
			assets: []asset.Asset{pod, sa},
			edges: []asset.Edge{
				exposedEdge("pod", "k8s_pod"),
				runsAsEdge("pod", "k8s_pod", "sa", "k8s_service_account", "executes_as"),
			},
			sigs: map[string]NodeSignals{"sa": privesc},
			want: map[string]int32{"pod": 1, "sa": 0},
		},
		{
			name:   "unreachable pod via service account",
			assets: []asset.Asset{pod, sa, role},
			edges: []asset.Edge{
				runsAsEdge("pod", "k8s_pod", "sa", "k8s_service_account", "executes_as"),
				runsAsEdge("sa", "k8s_service_account", "role", "iam_role", "executes_as"),
			},
			sigs: map[string]NodeSignals{"role": privesc},
			want: map[string]int32{"pod": 0, "sa": 0, "role": 0},
		},
		{
			name:   "IRSA-style direct pod to role",
			assets: []asset.Asset{pod, role},
			edges:  []asset.Edge{exposedEdge("pod", "k8s_pod"), runsAsEdge("pod", "k8s_pod", "role", "iam_role", "executes_as")},
			sigs:   map[string]NodeSignals{"role": privesc},
			want:   map[string]int32{"pod": 1, "role": 0},
		},
		{
			name:   "multiple roles, one with privesc",
			assets: []asset.Asset{inst, role, role2},
			edges: []asset.Edge{
				exposedEdge("inst", "ec2_instance"),
				runsAsEdge("inst", "ec2_instance", "role", "iam_role", "has_role"),
				runsAsEdge("inst", "ec2_instance", "role2", "iam_role", "executes_as"),
			},
			sigs: map[string]NodeSignals{"role2": privesc},
			want: map[string]int32{"inst": 1, "role": 0, "role2": 0},
		},
		{
			name:   "multiple roles, none with privesc",
			assets: []asset.Asset{inst, role, role2},
			edges: []asset.Edge{
				exposedEdge("inst", "ec2_instance"),
				runsAsEdge("inst", "ec2_instance", "role", "iam_role", "has_role"),
				runsAsEdge("inst", "ec2_instance", "role2", "iam_role", "executes_as"),
			},
			sigs: map[string]NodeSignals{},
			want: map[string]int32{"inst": 0, "role": 0, "role2": 0},
		},
		{
			name:   "federated_access is trust, not runs-as",
			assets: []asset.Asset{pod, sa, role},
			edges: []asset.Edge{
				exposedEdge("pod", "k8s_pod"),
				runsAsEdge("pod", "k8s_pod", "sa", "k8s_service_account", "executes_as"),
				runsAsEdge("sa", "k8s_service_account", "role", "iam_role", "federated_access"),
			},
			sigs: map[string]NodeSignals{"role": privesc},
			want: map[string]int32{"pod": 0, "sa": 0, "role": 0},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, toxicByID(c.assets, c.edges, c.sigs))
		})
	}
}

// The producer chains the rule exists for must land inside toxicMaxHops under the
// real reach rules: the workloads that run as roles are behind the exposed node.
func TestToxicCombo_ProducerChainsLandWithinTheBound(t *testing.T) {
	hops, _ := internetHops([]asset.Edge{
		exposedEdge("ing", "k8s_ingress"),
		runsAsEdge("ing", "k8s_ingress", "svc", "k8s_service", "routes_to"),
		runsAsEdge("svc", "k8s_service", "pod", "k8s_pod", "targets"),
		exposedEdge("lb", "load_balancer"),
		runsAsEdge("lb", "load_balancer", "ecs", "ecs_service", "routes_to"),
	})
	assert.Equal(t, 2, hops["pod"], "ingress → service → pod")
	assert.Equal(t, 1, hops["ecs"], "load balancer → ECS service")
}

// The load digest's topology pass runs with nil signals. toxic_combo must then be
// 0 everywhere, or a privesc change on a role would move the Topo half and force
// a full rebuild instead of the in-place signal refresh that owns the column.
func TestToxicCombo_StaysOutOfTopoDigest(t *testing.T) {
	assets := []asset.Asset{{ID: "vm", Type: "ec2_instance", RiskScore: 10}, {ID: "role", Type: "iam_role", RiskScore: 10}}
	edges := []asset.Edge{exposedEdge("vm", "ec2_instance"), runsAsEdge("vm", "ec2_instance", "role", "iam_role", "has_role")}
	ov := newReachOverlay(edges)

	clean, err := computeLoadDigest(assets, edges, ov, map[string]NodeSignals{}, true)
	require.NoError(t, err)
	toxic, err := computeLoadDigest(assets, edges, ov, map[string]NodeSignals{"role": {PrivescCount: 1}}, true)
	require.NoError(t, err)
	assert.Equal(t, clean.Topo, toxic.Topo, "toxic_combo leaked into the Topo half")
	assert.NotEqual(t, clean.Signals, toxic.Signals, "the role's privesc count must move the Signals half")
}

func toxicAssetIDs(t *testing.T, svc *Service) []string {
	t.Helper()
	res, err := svc.RunCypher(context.Background(), `MATCH (a:Asset {toxic_combo: 1}) RETURN a`, 100, 100)
	require.NoError(t, err)
	ids := make([]string, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		ids = append(ids, n.ID)
	}
	sort.Strings(ids)
	return ids
}

func toxicWorkload(t *testing.T, svc *Service, id string) bool {
	t.Helper()
	res, err := svc.RunCypher(context.Background(), `MATCH (n:K8sWorkload {id: "`+id+`"}) RETURN n`, 10, 10)
	require.NoError(t, err)
	require.Len(t, res.Nodes, 1)
	return res.Nodes[0].ToxicCombo
}

// TestToxicCombo_CypherAndSignalRefresh runs the flag end to end on the in-process
// engine: the Cypher an analyst or agent writes returns exactly the toxic entry
// points, and a signal-only refresh that moves ONLY a role's privesc count (the
// workloads' own rollup rows unchanged) rewrites the workloads that run as it, in
// Ladybug and in the served signal cache — through the sync gate's signals path
// and through RefreshSignals directly.
func TestToxicCombo_CypherAndSignalRefresh(t *testing.T) {
	ctx := context.Background()
	svc, err := Open("", 64, 0, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	assets := []asset.Asset{
		{ID: "vm-toxic", Name: "web", Type: "ec2_instance", Provider: "aws", RiskScore: 50},
		{ID: "vm-clean", Name: "web2", Type: "ec2_instance", Provider: "aws", RiskScore: 50},
		{ID: "vm-internal", Name: "int", Type: "ec2_instance", Provider: "aws", RiskScore: 50},
		{ID: "ing-1", Name: "edge", Type: "k8s_ingress", Provider: "aws", RiskScore: 40},
		{ID: "svc-1", Name: "api-svc", Type: "k8s_service", Provider: "aws", RiskScore: 40},
		{ID: "pod-1", Name: "api", Type: "k8s_pod", Provider: "aws", RiskScore: 40},
		{ID: "sa-1", Name: "api-sa", Type: "k8s_service_account", Provider: "aws", RiskScore: 40},
		{ID: "role-admin", Name: "admin", Type: "iam_role", Provider: "aws", RiskScore: 30},
		{ID: "role-ro", Name: "ro", Type: "iam_role", Provider: "aws", RiskScore: 30},
	}
	edges := []asset.Edge{
		exposedEdge("vm-toxic", "ec2_instance"),
		exposedEdge("vm-clean", "ec2_instance"),
		exposedEdge("ing-1", "k8s_ingress"),
		runsAsEdge("ing-1", "k8s_ingress", "svc-1", "k8s_service", "routes_to"),
		runsAsEdge("svc-1", "k8s_service", "pod-1", "k8s_pod", "targets"),
		runsAsEdge("vm-toxic", "ec2_instance", "role-admin", "iam_role", "has_role"),
		runsAsEdge("vm-clean", "ec2_instance", "role-ro", "iam_role", "executes_as"),
		runsAsEdge("vm-internal", "ec2_instance", "role-admin", "iam_role", "executes_as"),
		runsAsEdge("pod-1", "k8s_pod", "sa-1", "k8s_service_account", "executes_as"),
		runsAsEdge("sa-1", "k8s_service_account", "role-admin", "iam_role", "executes_as"),
	}
	build := map[string]NodeSignals{"vm-toxic": {MaxScore: 70}, "role-admin": {PrivescCount: 2}}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{build}))

	assert.Equal(t, []string{"vm-toxic"}, toxicAssetIDs(t, svc))
	assert.True(t, toxicWorkload(t, svc, "pod-1"), "ingress → service → pod (hop 2) → SA → admin role")
	assert.False(t, toxicWorkload(t, svc, "sa-1"), "the identity never carries the flag")
	cached, err := svc.NodeSignals(ctx, "pod-1")
	require.NoError(t, err)
	assert.True(t, cached.ToxicCombo)

	// The admin role loses its privesc path; nothing about the workloads changed.
	// Same topology, so the digest gate must take the in-place signals path.
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges},
		stubSignals{map[string]NodeSignals{"vm-toxic": {MaxScore: 70}}}))
	require.Equal(t, syncPathSignals, svc.LastSyncPath())
	assert.Empty(t, toxicAssetIDs(t, svc))
	assert.False(t, toxicWorkload(t, svc, "pod-1"))
	cached, err = svc.NodeSignals(ctx, "pod-1")
	require.NoError(t, err)
	assert.False(t, cached.ToxicCombo, "the cache still serves the old toxic_combo")

	// The read-only role gains one: vm-clean becomes a toxic entry point.
	require.NoError(t, svc.RefreshSignals(ctx, stubSignals{map[string]NodeSignals{
		"vm-toxic": {MaxScore: 70}, "role-ro": {PrivescCount: 1},
	}}))
	assert.Equal(t, []string{"vm-clean"}, toxicAssetIDs(t, svc))
	cached, err = svc.NodeSignals(ctx, "vm-clean")
	require.NoError(t, err)
	assert.True(t, cached.ToxicCombo)
}
