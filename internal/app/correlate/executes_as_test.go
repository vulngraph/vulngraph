package correlate

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func TestExecutesAs_AWSLambdaAndGCEServiceAccount(t *testing.T) {
	g := NewGraph([]asset.Asset{
		// AWS: lambda runs as a role ARN that is in inventory.
		{ID: "arn:aws:lambda::1:function:f", Type: "lambda_function", Provider: asset.ProviderAWS,
			Metadata: map[string]string{"exec_role": "arn:aws:iam::1:role/fn"}},
		{ID: "arn:aws:iam::1:role/fn", Type: "iam_role", Provider: asset.ProviderAWS},
		// GCP: gce instance runs as a service account in inventory.
		{ID: "proj/vm", Type: "gce_instance", Provider: asset.ProviderGCP,
			Metadata: map[string]string{"exec_role": "serviceAccount:sa@proj.iam.gserviceaccount.com"}},
		{ID: "serviceAccount:sa@proj.iam.gserviceaccount.com", Type: "gcp_service_account", Provider: asset.ProviderGCP},
	})

	edges := ExecutesAs{}.Correlate(g)
	require.Len(t, edges, 2)

	bySrc := map[string]asset.Edge{}
	for _, e := range edges {
		bySrc[e.SrcID] = e
		require.Equal(t, EdgeExecutesAs, e.EdgeType)
	}
	require.Equal(t, "arn:aws:iam::1:role/fn", bySrc["arn:aws:lambda::1:function:f"].DstID)
	require.Equal(t, "iam_role", bySrc["arn:aws:lambda::1:function:f"].DstType)
	require.Equal(t, "serviceAccount:sa@proj.iam.gserviceaccount.com", bySrc["proj/vm"].DstID)
	require.Equal(t, "gcp_service_account", bySrc["proj/vm"].DstType)
}

func TestExecutesAs_NoEdgeWhenTargetMissing(t *testing.T) {
	// exec_role names a role that isn't in inventory → no dangling edge.
	g := NewGraph([]asset.Asset{
		{ID: "fn", Type: "lambda_function", Provider: asset.ProviderAWS,
			Metadata: map[string]string{"exec_role": "arn:aws:iam::1:role/absent"}},
	})
	require.Empty(t, ExecutesAs{}.Correlate(g))
}

// An annotation naming a role is a claim anyone who can edit the object can
// make. The edge is kept, and says whether the role's trust policy backs it: a
// claim the trust policy refuses is a claims_identity edge, never executes_as.
func TestExecutesAs_AnnotationIsCheckedAgainstTheTrustPolicy(t *testing.T) {
	const role = "arn:aws:iam::111122223333:role/prod-admin"
	annotatedSA := func(cluster, ns, name string) asset.Asset {
		sa := k8sSA(cluster, ns, name)
		sa.Metadata = map[string]string{"namespace": ns, "exec_role": role}
		return sa
	}
	pod := func(cluster, ns, sa string) asset.Asset {
		return asset.Asset{ID: cluster + "/pod/" + ns + "/p", Type: "k8s_pod",
			Metadata: map[string]string{"namespace": ns, "service_account": sa, "exec_role": role}}
	}
	trusted := irsaRole(role, testOIDCProvider, "system:serviceaccount:prod:admin")

	tests := []struct {
		name       string
		assets     []asset.Asset
		src        string
		edgeType   string
		confidence string
		basis      string
	}{
		{"the trust policy admits the ServiceAccount",
			[]asset.Asset{eksCluster("prod"), trusted, annotatedSA("prod", "prod", "admin")},
			"prod/namespace/prod/serviceaccount/admin", EdgeExecutesAs, confidenceHigh, basisTrustPolicy},
		{"a pod under the admitted ServiceAccount",
			[]asset.Asset{eksCluster("prod"), trusted, annotatedSA("prod", "prod", "admin"), pod("prod", "prod", "admin")},
			"prod/pod/prod/p", EdgeExecutesAs, confidenceHigh, basisTrustPolicy},
		{"the trust policy admits a different ServiceAccount",
			[]asset.Asset{eksCluster("prod"), trusted, annotatedSA("prod", "dev", "x")},
			"prod/namespace/dev/serviceaccount/x", EdgeClaimsIdentity, confidenceLow, basisAnnotationNotTrusted},
		{"a pod under a ServiceAccount the trust policy does not admit",
			[]asset.Asset{eksCluster("prod"), trusted, annotatedSA("prod", "dev", "x"), pod("prod", "dev", "x")},
			"prod/pod/dev/p", EdgeClaimsIdentity, confidenceLow, basisAnnotationNotTrusted},
		{"the role's trust document was not read",
			[]asset.Asset{eksCluster("prod"), {ID: role, Type: "iam_role"}, annotatedSA("prod", "prod", "admin")},
			"prod/namespace/prod/serviceaccount/admin", EdgeExecutesAs, confidenceMedium, basisAnnotationUnverified},
		{"the trust names the ServiceAccount but the issuing cluster is ambiguous",
			[]asset.Asset{trusted, annotatedSA("blue", "prod", "admin"), annotatedSA("green", "prod", "admin")},
			"blue/namespace/prod/serviceaccount/admin", EdgeExecutesAs, confidenceMedium, basisAnnotationUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *asset.Edge
			for _, e := range (ExecutesAs{}).Correlate(NewGraph(tt.assets)) {
				if e.SrcID == tt.src {
					got = &e
				}
			}
			require.NotNil(t, got, "the edge is kept whatever the verdict")
			require.Equal(t, role, got.DstID)
			require.Equal(t, tt.edgeType, got.EdgeType)
			require.Equal(t, tt.confidence, got.Properties["confidence"])
			require.Equal(t, tt.basis, got.Properties["basis"])
		})
	}
}

// A cloud-configured execution role is not an annotation claim.
func TestExecutesAs_CloudConfiguredRoleCarriesNoConfidence(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "fn", Type: "lambda_function", Metadata: map[string]string{"exec_role": "arn:aws:iam::1:role/fn"}},
		{ID: "arn:aws:iam::1:role/fn", Type: "iam_role"},
	})
	edges := ExecutesAs{}.Correlate(g)
	require.Len(t, edges, 1)
	require.NotContains(t, edges[0].Properties, "confidence")
	require.NotContains(t, edges[0].Properties, "basis")
}

// A pod's GKE Workload Identity exec_role is the same unverified claim
// GCPWorkloadIdentity stamps on the ServiceAccount's edge.
func TestExecutesAs_GKEAnnotationIsUnverified(t *testing.T) {
	const gcpSA = "serviceAccount:api@proj.iam.gserviceaccount.com"
	g := NewGraph([]asset.Asset{
		{ID: "gke/pod/prod/api-1", Type: "k8s_pod",
			Metadata: map[string]string{"namespace": "prod", "service_account": "api", "exec_role": gcpSA}},
		{ID: gcpSA, Type: "gcp_service_account"},
	})
	edges := ExecutesAs{}.Correlate(g)
	require.Len(t, edges, 1)
	require.Equal(t, EdgeExecutesAs, edges[0].EdgeType, "an unverified claim is still followed")
	require.Equal(t, confidenceMedium, edges[0].Properties["confidence"])
	require.Equal(t, basisAnnotationUnverified, edges[0].Properties["basis"])
}

// The edge's destination type is the principal's own type, not a guess from
// the shape of its ID.
func TestExecutesAs_DestinationTypeIsThePrincipalsType(t *testing.T) {
	tests := []struct {
		principalID   string
		principalType string
	}{
		{"arn:aws:iam::1:role/fn", "iam_role"},
		{"serviceAccount:sa@proj.iam.gserviceaccount.com", "gcp_service_account"},
		{"azure_managed_identity:0000-1111", "azure_managed_identity"},
		{"azure_managed_identity:2222-3333", "azure_service_principal"},
	}
	for _, tt := range tests {
		t.Run(tt.principalType, func(t *testing.T) {
			g := NewGraph([]asset.Asset{
				{ID: "workload", Type: "azure_vm", Metadata: map[string]string{"exec_role": tt.principalID}},
				{ID: tt.principalID, Type: tt.principalType},
			})
			edges := ExecutesAs{}.Correlate(g)
			require.Len(t, edges, 1)
			require.Equal(t, tt.principalType, edges[0].DstType)
		})
	}
}

// The staged sweep feeds a rule its context plus one page of the other rows.
// The trust check needs the role, the ServiceAccount and its cluster together,
// so they must all be context: otherwise the verdict would depend on which
// rows happened to share a page with the workload.
func TestExecutesAs_StagedVerdictDoesNotDependOnPaging(t *testing.T) {
	const role = "arn:aws:iam::111122223333:role/prod-admin"
	sa := k8sSA("prod", "prod", "admin")
	sa.Metadata = map[string]string{"namespace": "prod", "exec_role": role}
	rows := []asset.Asset{eksCluster("prod"), irsaRole(role, testOIDCProvider, "system:serviceaccount:prod:admin"), sa}
	for i := range 7 {
		rows = append(rows, asset.Asset{ID: fmt.Sprintf("prod/pod/prod/p%d", i), Type: "k8s_pod",
			Metadata: map[string]string{"namespace": "prod", "service_account": "admin", "exec_role": role}})
	}
	legacy := &fakeWriter{}
	_, err := NewService(fakeLoader{assets: rows}, legacy, []Rule{ExecutesAs{}}).Correlate(context.Background())
	require.NoError(t, err)
	require.Len(t, legacy.got, 8)
	for _, e := range legacy.got {
		require.Equal(t, confidenceHigh, e.Properties["confidence"], "%s -> %s", e.SrcID, e.DstID)
	}
	limits := DefaultStagedViewLimits()
	limits.PageRows = 1
	staged := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, staged, []Rule{ExecutesAs{}}).WithStagedViews(limits).Correlate(context.Background())
	require.NoError(t, err)
	require.ElementsMatch(t, legacy.got, staged.got)

	partial := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, partial, []Rule{ExecutesAs{}}).WithStagedViews(limits).PartialCorrelate(context.Background(), []string{"prod/pod/prod/p3"})
	require.NoError(t, err)
	var changed []asset.Edge
	for _, e := range partial.got {
		if e.SrcID == "prod/pod/prod/p3" {
			changed = append(changed, e)
		}
	}
	require.Len(t, changed, 1)
	require.Equal(t, confidenceHigh, changed[0].Properties["confidence"])
}

// A GKE pod runs as the GCP service account its ServiceAccount is annotated
// with; the Kubernetes collector resolves that onto the pod as
// "serviceAccount:<email>", the ID gcp_service_account assets carry. The pod
// must get its executes_as edge on the legacy path, on the staged path
// whatever the paging, and when a partial run touches only the pod. A bare
// email names no principal and gets none.
func TestExecutesAs_GKEPodReachesItsGCPServiceAccount(t *testing.T) {
	const (
		email = "api@proj.iam.gserviceaccount.com"
		gcpSA = "serviceAccount:" + email
	)
	sa := k8sSA("gke", "prod", "api")
	sa.Metadata = map[string]string{"namespace": "prod", "iam.gke.io/gcp-service-account": email}
	rows := []asset.Asset{
		{ID: gcpSA, Type: "gcp_service_account", AccountID: "proj"},
		sa,
		{ID: "gke/pod/prod/bare", Type: "k8s_pod",
			Metadata: map[string]string{"namespace": "prod", "service_account": "api", "exec_role": email}},
	}
	var want []asset.Edge
	for i := range 5 {
		id := fmt.Sprintf("gke/pod/prod/api-%d", i)
		rows = append(rows, asset.Asset{ID: id, Type: "k8s_pod",
			Metadata: map[string]string{"namespace": "prod", "service_account": "api", "exec_role": gcpSA}})
		want = append(want, asset.Edge{
			SrcID: id, SrcType: "k8s_pod", DstID: gcpSA, DstType: "gcp_service_account", EdgeType: EdgeExecutesAs,
			Properties: map[string]string{"origin": edgeOrigin, "rule": "executes_as",
				"confidence": confidenceMedium, "basis": basisAnnotationUnverified},
		})
	}
	rules := []Rule{ExecutesAs{}}
	ctx := context.Background()

	legacy := &fakeWriter{}
	_, err := NewService(fakeLoader{assets: rows}, legacy, rules).Correlate(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, want, legacy.got)

	limits := DefaultStagedViewLimits()
	limits.PageRows = 1
	staged := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, staged, rules).WithStagedViews(limits).Correlate(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, legacy.got, staged.got)

	partial := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, partial, rules).WithStagedViews(limits).
		PartialCorrelate(ctx, []string{"gke/pod/prod/api-3"})
	require.NoError(t, err)
	require.Equal(t, want[3:4], partial.got)
}

// prodAdminRole admits only the `admin` ServiceAccount of namespace `prod`.
const prodAdminRole = "arn:aws:iam::111122223333:role/prod-admin"

// refusedClaimRows is the counterexample: a ServiceAccount in `dev` annotated
// with the prod-admin role, and pods running under it carrying the same
// annotation. trustSubject is the one subject the role's trust policy admits.
func refusedClaimRows(trustSubject string, pods int) []asset.Asset {
	sa := k8sSA("prod", "dev", "x")
	sa.Metadata = map[string]string{"namespace": "dev", "exec_role": prodAdminRole}
	rows := []asset.Asset{eksCluster("prod"), irsaRole(prodAdminRole, testOIDCProvider, trustSubject), sa}
	for i := range pods {
		rows = append(rows, asset.Asset{ID: fmt.Sprintf("prod/pod/dev/p%d", i), Type: "k8s_pod",
			Metadata: map[string]string{"namespace": "dev", "service_account": "x", "exec_role": prodAdminRole}})
	}
	return rows
}

// reachedFrom walks the attacker-movement edge types (the registry's Reach
// set, as graphstore's internet-hops BFS does) from one asset.
func reachedFrom(edges []asset.Edge, start string) map[string]bool {
	reach := graphschema.ReachEdgeTypes()
	seen := map[string]bool{start: true}
	for frontier := []string{start}; len(frontier) > 0; {
		var next []string
		for _, e := range edges {
			if reach[e.EdgeType] && seen[e.SrcID] && !seen[e.DstID] {
				seen[e.DstID] = true
				next = append(next, e.DstID)
			}
		}
		frontier = next
	}
	return seen
}

// A pod under a ServiceAccount whose annotation the role's trust policy
// refuses must not reach the role: not directly, and not through the
// ServiceAccount it really does run as. Both hops into the role are the same
// claim, so both are claims_identity.
func TestExecutesAs_RefusedClaimIsNotReachableThroughTheServiceAccount(t *testing.T) {
	const pod, sa = "prod/pod/dev/p0", "prod/namespace/dev/serviceaccount/x"
	rules := []Rule{ExecutesAs{}, K8sPodServiceAccount{}, IRSATrust{}}
	edgesFor := func(trustSubject string) []asset.Edge {
		w := &fakeWriter{}
		_, err := NewService(fakeLoader{assets: refusedClaimRows(trustSubject, 1)}, w, rules).Correlate(context.Background())
		require.NoError(t, err)
		return w.got
	}
	typeOf := func(edges []asset.Edge, src, dst string) []string {
		var types []string
		for _, e := range edges {
			if e.SrcID == src && e.DstID == dst {
				types = append(types, e.EdgeType)
			}
		}
		return types
	}

	refused := edgesFor("system:serviceaccount:prod:admin")
	require.Equal(t, []string{EdgeExecutesAs}, typeOf(refused, pod, sa), "a pod does run as its ServiceAccount")
	require.Equal(t, []string{EdgeClaimsIdentity}, typeOf(refused, sa, prodAdminRole))
	require.Equal(t, []string{EdgeClaimsIdentity}, typeOf(refused, pod, prodAdminRole))
	reached := reachedFrom(refused, pod)
	require.True(t, reached[sa])
	require.False(t, reached[prodAdminRole], "a refused annotation must not put the role within reach")
	for _, e := range refused {
		if e.EdgeType == EdgeClaimsIdentity {
			require.Equal(t, confidenceLow, e.Properties["confidence"])
			require.Equal(t, basisAnnotationNotTrusted, e.Properties["basis"])
			require.Equal(t, "executes_as", e.Properties["rule"])
		}
	}

	// Control: the same objects, with a trust policy that admits dev:x.
	admitted := edgesFor("system:serviceaccount:dev:x")
	require.ElementsMatch(t, []string{EdgeExecutesAs, EdgeFederatedAccess}, typeOf(admitted, sa, prodAdminRole))
	require.Equal(t, []string{EdgeExecutesAs}, typeOf(admitted, pod, prodAdminRole))
	require.True(t, reachedFrom(admitted, pod)[prodAdminRole])
}

// The production path is the staged sweep and the partial run. A refused claim
// must come out as the same claims_identity edges whatever the paging, when
// only a pod changed, and when only the role changed — a trust policy edit is
// what flips the verdict, in either direction.
func TestExecutesAs_StagedRefusedClaimMatchesLegacy(t *testing.T) {
	ctx := context.Background()
	rules := []Rule{ExecutesAs{}}
	limits := DefaultStagedViewLimits()
	limits.PageRows = 1
	legacyEdges := func(rows []asset.Asset) []asset.Edge {
		w := &fakeWriter{}
		_, err := NewService(fakeLoader{assets: rows}, w, rules).Correlate(ctx)
		require.NoError(t, err)
		return w.got
	}
	// staged runs the staged service over rows: a full sweep when no row is
	// named as changed, a partial run otherwise.
	staged := func(rows []asset.Asset, changed ...string) []asset.Edge {
		w := &fakeWriter{}
		svc := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, w, rules).WithStagedViews(limits)
		var err error
		if len(changed) == 0 {
			_, err = svc.Correlate(ctx)
		} else {
			_, err = svc.PartialCorrelate(ctx, changed)
		}
		require.NoError(t, err)
		return w.got
	}
	into := func(edges []asset.Edge, srcs ...string) []asset.Edge {
		var out []asset.Edge
		for _, e := range edges {
			for _, src := range srcs {
				if e.SrcID == src {
					out = append(out, e)
				}
			}
		}
		return out
	}

	refusedRows := refusedClaimRows("system:serviceaccount:prod:admin", 7)
	legacy := legacyEdges(refusedRows)
	require.Len(t, legacy, 8)
	for _, e := range legacy {
		require.Equal(t, EdgeClaimsIdentity, e.EdgeType, "%s -> %s", e.SrcID, e.DstID)
	}

	require.ElementsMatch(t, legacy, staged(refusedRows))

	const pod = "prod/pod/dev/p3"
	require.Equal(t, into(legacy, pod), into(staged(refusedRows, pod), pod))

	require.ElementsMatch(t, legacy, staged(refusedRows, prodAdminRole),
		"a tightened trust policy must re-derive every workload that claims the role")

	// The trust policy now admits dev:x: the role is the only changed row, and
	// every claim on it becomes an executes_as edge again.
	admittedRows := refusedClaimRows("system:serviceaccount:dev:x", 7)
	admitted := legacyEdges(admittedRows)
	require.Len(t, admitted, 8)
	for _, e := range admitted {
		require.Equal(t, EdgeExecutesAs, e.EdgeType, "%s -> %s", e.SrcID, e.DstID)
		require.Equal(t, confidenceHigh, e.Properties["confidence"])
	}
	require.ElementsMatch(t, admitted, staged(admittedRows, prodAdminRole))
}

// A task definition no service runs is run as a standalone or scheduled task,
// so its task role is a workload identity like a service's.
func TestExecutesAs_StandaloneECSTaskDefinition(t *testing.T) {
	role := asset.Asset{ID: "arn:aws:iam::111111111111:role/batch", Type: "iam_role"}
	td := asset.Asset{ID: "arn:aws:ecs:eu-west-1:111111111111:task-definition/batch", Type: "ecs_task_definition",
		Metadata: map[string]string{"exec_role": role.ID}}
	edges := ExecutesAs{}.Correlate(NewGraph([]asset.Asset{role, td}))
	require.Len(t, edges, 1)
	require.Equal(t, td.ID, edges[0].SrcID)
	require.Equal(t, "ecs_task_definition", edges[0].SrcType)
	require.Equal(t, role.ID, edges[0].DstID)
	require.Contains(t, ExecutesAs{}.InterestedIn(), "ecs_task_definition")
}
