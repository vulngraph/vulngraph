package assetctx

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

const (
	deployID = "prod/deployment/shop/payments-api"
	podID    = "prod/pod/shop/payments-api-6b8f-x1"
)

var (
	deployment = asset.Asset{ID: deployID, Name: "payments-api", Type: "k8s_deployment", Region: "prod",
		Metadata: map[string]string{"namespace": "shop"}}
	ownedPod = asset.Asset{ID: podID, Name: "payments-api-6b8f-x1", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"owner_kind": "Deployment", "owner_name": "payments-api", "namespace": "shop"},
		Tags:     map[string]string{"app": "payments"}}
	otherPod = asset.Asset{ID: "prod/pod/shop/payments-api-batch-0", Name: "payments-api-batch-0", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"owner_kind": "StatefulSet", "owner_name": "payments-api-batch", "namespace": "shop"}}
)

// fakeGraph answers the walks a workload investigation makes.
type fakeGraph struct {
	pods       []asset.Asset
	podsErr    error
	listFn     func(asset.Filter) ([]asset.Asset, error) // replaces pods/podsErr
	filters    *[]asset.Filter
	inbound    []asset.Asset
	inTrunc    bool
	inErr      error
	edges      []asset.Edge // every edge in the graph; an outward walk returns the seed's own
	reach      []asset.Asset
	reachTrunc bool
	reachErr   error
	gone       map[string]bool // pods whose walk finds no such asset
	outReach   []asset.Asset   // what a plain outward walk of a pod finds
	outErr     error
	outTrunc   bool
	outFloor   string             // each pod walk's own lower bound
	walkCtxs   *[]context.Context // the context each outward pod walk ran under
	// unswept makes ExposureTier answer unknown (no completed sweep covered the
	// asset); tierErr fails it. By default the asset's tier is none.
	unswept bool
	tierErr error
}

func (f fakeGraph) ExposureTier(context.Context, asset.Asset) (string, error) {
	switch {
	case f.tierErr != nil:
		return asset.ExposureTierUnknown, f.tierErr
	case f.unswept:
		return asset.ExposureTierUnknown, nil
	}
	return asset.PublicAccessNone, nil
}

func (f fakeGraph) BlastRadius(ctx context.Context, seed string, _ int) (asset.BlastRadius, error) {
	if f.walkCtxs != nil {
		*f.walkCtxs = append(*f.walkCtxs, ctx)
	}
	if f.gone[seed] {
		return asset.BlastRadius{}, fmt.Errorf("BlastRadius: seed: %w", asset.ErrNotFound)
	}
	if f.reachErr != nil {
		return asset.BlastRadius{}, f.reachErr
	}
	return asset.BlastRadius{SeedID: seed, Assets: append([]asset.Asset{{ID: seed}}, f.reach...), Truncated: f.reachTrunc, LowerBound: f.outFloor}, nil
}

func (f fakeGraph) BlastRadiusDir(ctx context.Context, seed string, _ int, dir asset.Direction) (asset.BlastRadius, error) {
	if dir == asset.DirIn {
		if f.inErr != nil {
			return asset.BlastRadius{}, f.inErr
		}
		return asset.BlastRadius{SeedID: seed, Assets: append([]asset.Asset{{ID: seed}}, f.inbound...), Truncated: f.inTrunc}, nil
	}
	if f.outErr != nil {
		return asset.BlastRadius{}, f.outErr
	}
	if f.walkCtxs != nil {
		*f.walkCtxs = append(*f.walkCtxs, ctx)
	}
	br := asset.BlastRadius{SeedID: seed, Assets: []asset.Asset{{ID: seed}}, Truncated: f.outTrunc, LowerBound: f.outFloor}
	if seed == podID {
		br.Assets = append(br.Assets, f.outReach...)
		for _, x := range f.outReach {
			br.Edges = append(br.Edges, asset.Edge{SrcID: seed, DstID: x.ID, EdgeType: "can_access"})
		}
	}
	for _, e := range f.edges {
		if e.SrcID == seed {
			br.Edges = append(br.Edges, e)
		}
	}
	return br, nil
}

func (f fakeGraph) List(_ context.Context, flt asset.Filter) ([]asset.Asset, error) {
	if f.filters != nil {
		*f.filters = append(*f.filters, flt)
	}
	if f.listFn != nil {
		return f.listFn(flt)
	}
	return f.pods, f.podsErr
}

type fakeImageFindings struct {
	fs  []finding.Finding
	err error
	ids []string
}

func (f *fakeImageFindings) ByResourceIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	f.ids = ids
	return f.fs, f.err
}

func investigateWorkload(g fakeGraph, ff *fakeImageFindings) map[string]any {
	return NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(g, ff).
		Investigate(context.Background(), deployment, match, 20)
}

func workloadInfo(g fakeGraph) map[string]any {
	return investigateWorkload(g, &fakeImageFindings{})["workload"].(map[string]any)
}

// publicLBEdges is what the correlator itself emits for a Service of type
// LoadBalancer (with the given metadata) selecting ownedPod, so the tests
// cannot drift from the real edge shape: the internet edge lands on the pod
// and on its owning workload, not on the Service.
func publicLBEdges(t *testing.T, svcMeta map[string]string) []asset.Edge {
	t.Helper()
	meta := map[string]string{"namespace": "shop", "type": "LoadBalancer", "selector": "app=payments"}
	for k, v := range svcMeta {
		meta[k] = v
	}
	svc := asset.Asset{ID: "prod/service/shop/payments-lb", Type: "k8s_service", PublicIP: "203.0.113.7", Metadata: meta}
	edges := correlate.K8sServiceTargets{}.Correlate(correlate.NewGraph([]asset.Asset{svc, ownedPod}))
	var exposed int
	for _, e := range edges {
		if e.EdgeType == correlate.EdgeExposedToInternet {
			exposed++
		}
	}
	require.Equal(t, 2, exposed, "the correlator exposes the pod and its workload")
	return edges
}

func TestInvestigateWorkload(t *testing.T) {
	ingress := asset.Asset{ID: "prod/ingress/shop/payments-api/pay.example.net", Type: "k8s_ingress", Domain: "pay.example.net"}
	service := asset.Asset{ID: "prod/service/shop/payments-api", Type: "k8s_service"}
	ingressExposed := func(tier string) asset.Edge {
		return asset.Edge{SrcID: ingress.ID, SrcType: "k8s_ingress", DstID: "internet", DstType: "internet", EdgeType: "exposed_to_internet",
			Properties: map[string]string{"via": "k8s_ingress", asset.EdgePropPublicAccess: tier}}
	}
	reach := []asset.Asset{
		{ID: "pkg:deb/debian/libxml2@2.9", Type: "package"},
		{ID: "prod/namespace/shop/serviceaccount/payments", Type: "k8s_service_account"},
		{ID: "prod/clusterrole/payments-secrets-reader", Type: "k8s_cluster_role"},
	}
	g := fakeGraph{pods: []asset.Asset{ownedPod, otherPod}, inbound: []asset.Asset{service, ingress}, reach: reach}

	t.Run("the reach comes from the pods, identity before packages", func(t *testing.T) {
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, true, out["blast_radius_known"])
		require.Equal(t, 3, out["blast_radius_count"])
		require.Equal(t, false, out["blast_radius_truncated"])
		assets := out["blast_radius_assets"].([]ReachableRow)
		require.Equal(t, "package", assets[len(assets)-1].Type)
		info := out["workload"].(map[string]any)
		require.Equal(t, []string{podID}, info["pods"], "only pods owned by this workload")
		require.Equal(t, 1, info["pods_total"])
		require.Equal(t, false, info["pods_truncated"])
		require.Contains(t, out["investigation_summary"], "blast radius reaches 3 assets")
	})

	t.Run("a public LoadBalancer exposes the workload through the edge on the workload and its pod", func(t *testing.T) {
		g := g
		g.edges = publicLBEdges(t, nil)
		info := workloadInfo(g)
		require.Equal(t, true, info["exposure_known"])
		require.Equal(t, "confirmed", info["internet_exposure"])
		routes := info["internet_routes"].([]map[string]string)
		require.ElementsMatch(t, []map[string]string{
			{"id": deployID, "type": "k8s_deployment", "public_access": "confirmed", "via": "k8s_public_service",
				"service": "prod/service/shop/payments-lb", "via_pod": podID},
			{"id": podID, "type": "k8s_pod", "public_access": "confirmed", "via": "k8s_public_service",
				"service": "prod/service/shop/payments-lb"},
		}, routes)
		require.Contains(t, investigateWorkload(g, &fakeImageFindings{})["investigation_summary"], "internet exposure confirmed")
	})
	t.Run("a source-restricted LoadBalancer is possible exposure, never confirmed", func(t *testing.T) {
		g := g
		g.edges = publicLBEdges(t, map[string]string{"source_restricted": "true"})
		out := investigateWorkload(g, &fakeImageFindings{})
		info := out["workload"].(map[string]any)
		require.Equal(t, "possible", info["internet_exposure"])
		for _, r := range info["internet_routes"].([]map[string]string) {
			require.Equal(t, "possible", r["public_access"])
		}
		require.Contains(t, out["investigation_summary"], "internet exposure possible, not confirmed")
		require.NotContains(t, out["investigation_summary"], "exposure confirmed")
	})
	t.Run("an ingress with a confirmed internet edge exposes the workload", func(t *testing.T) {
		g := g
		g.edges = []asset.Edge{ingressExposed("confirmed")}
		info := workloadInfo(g)
		require.Equal(t, true, info["exposure_known"])
		require.Equal(t, "confirmed", info["internet_exposure"])
		require.Equal(t, []map[string]string{{"id": ingress.ID, "type": "k8s_ingress", "host": "pay.example.net",
			"public_access": "confirmed", "via": "k8s_ingress"}}, info["internet_routes"])
	})
	t.Run("an ingress with a possible tier is possible exposure", func(t *testing.T) {
		g := g
		g.edges = []asset.Edge{ingressExposed("possible")}
		require.Equal(t, "possible", workloadInfo(g)["internet_exposure"])
	})
	t.Run("a confirmed route outranks a possible one", func(t *testing.T) {
		g := g
		g.edges = append(publicLBEdges(t, map[string]string{"source_restricted": "true"}), ingressExposed("confirmed"))
		require.Equal(t, "confirmed", workloadInfo(g)["internet_exposure"])
	})
	t.Run("an edge observed as none is not a route", func(t *testing.T) {
		g := g
		g.edges = []asset.Edge{ingressExposed("none")}
		info := workloadInfo(g)
		require.Equal(t, "none", info["internet_exposure"])
		require.Empty(t, info["internet_routes"])
	})
	t.Run("a fully read workload with no route is known not exposed", func(t *testing.T) {
		out := investigateWorkload(g, &fakeImageFindings{})
		info := out["workload"].(map[string]any)
		require.Equal(t, true, info["exposure_known"])
		require.Equal(t, "none", info["internet_exposure"])
		require.Contains(t, out["investigation_summary"], "no internet route found")
	})
	t.Run("no route in the walk is unknown until a sweep covered the workload", func(t *testing.T) {
		for name, g := range map[string]fakeGraph{
			"unswept":   func() fakeGraph { g := g; g.unswept = true; return g }(),
			"tier read": func() fakeGraph { g := g; g.tierErr = errors.New("down"); return g }(),
		} {
			out := investigateWorkload(g, &fakeImageFindings{})
			info := out["workload"].(map[string]any)
			require.Equal(t, false, info["exposure_known"], name)
			require.NotContains(t, info, "internet_exposure", name)
			require.NotContains(t, out["investigation_summary"], "no internet route found", name)
		}
	})
	t.Run("an inbound walk cut at its node budget leaves exposure unknown", func(t *testing.T) {
		g := g
		g.inTrunc = true
		out := investigateWorkload(g, &fakeImageFindings{})
		info := out["workload"].(map[string]any)
		require.Equal(t, false, info["exposure_known"])
		require.NotContains(t, info, "internet_exposure")
		require.Contains(t, out["investigation_summary"], "internet exposure not measured")
	})
	t.Run("a route found on a cut walk is still reported, with exposure unknown", func(t *testing.T) {
		g := g
		g.inTrunc = true
		g.edges = []asset.Edge{ingressExposed("possible")}
		info := workloadInfo(g)
		require.Equal(t, false, info["exposure_known"])
		require.Equal(t, "possible", info["internet_exposure"])
	})
	t.Run("an unreadable inbound walk leaves exposure unknown", func(t *testing.T) {
		g := g
		g.inErr = errors.New("clickhouse down")
		info := workloadInfo(g)
		require.Equal(t, false, info["exposure_known"])
		require.NotContains(t, info, "internet_exposure")
	})
	t.Run("an unreadable outward walk of the workload leaves exposure unknown", func(t *testing.T) {
		g := g
		g.outErr = errors.New("clickhouse down")
		info := workloadInfo(g)
		require.Equal(t, false, info["exposure_known"])
		require.NotContains(t, info, "internet_exposure")
	})
	t.Run("more routes than are checked leave exposure unknown", func(t *testing.T) {
		g := g
		g.inbound = nil
		for i := 0; i <= maxExposureRoutes; i++ {
			g.inbound = append(g.inbound, asset.Asset{ID: fmt.Sprintf("prod/service/shop/s%d", i), Type: "k8s_service"})
		}
		require.Equal(t, false, workloadInfo(g)["exposure_known"])
	})
	t.Run("an unreadable pod list leaves the reach unknown, not zero", func(t *testing.T) {
		g := g
		g.podsErr = errors.New("clickhouse down")
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, false, out["blast_radius_known"])
		require.NotContains(t, out, "blast_radius_count")
		info := out["workload"].(map[string]any)
		require.Equal(t, false, info["pods_known"])
		require.Equal(t, false, info["exposure_known"], "pods that could not be read may be exposed")
		require.Contains(t, out["investigation_summary"], "blast radius unavailable")
	})
	t.Run("a failed pod walk leaves the reach unknown", func(t *testing.T) {
		g := g
		g.reachErr = errors.New("clickhouse down")
		require.Equal(t, false, investigateWorkload(g, &fakeImageFindings{})["blast_radius_known"])
	})
	t.Run("pods that all left the inventory leave the reach unknown, not zero", func(t *testing.T) {
		g := g
		g.gone = map[string]bool{podID: true}
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, false, out["blast_radius_known"])
		require.NotContains(t, out, "blast_radius_count")
	})
	t.Run("a pod that left the inventory is skipped while another is walked", func(t *testing.T) {
		second := ownedPod
		second.ID = podID + "-2"
		g := g
		g.pods = []asset.Asset{ownedPod, second}
		g.gone = map[string]bool{podID: true}
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, true, out["blast_radius_known"])
		require.Equal(t, 3, out["blast_radius_count"])
	})
	t.Run("a workload with no pods has an unmeasured reach, never 0", func(t *testing.T) {
		g := g
		g.pods = nil
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, false, out["blast_radius_known"])
		require.Equal(t, noPodsWhy, out["blast_radius_reason"])
		require.NotContains(t, out, "blast_radius_count")
		require.Equal(t, 0, out["workload"].(map[string]any)["pods_total"])
	})
	t.Run("a workload without the wiring is investigated as a bare asset", func(t *testing.T) {
		out := NewService(fakeBlast{a: deployment}, assetFindingsByID()).Investigate(context.Background(), deployment, match, 20)
		require.NotContains(t, out, "workload")
	})
	t.Run("a pod is not a workload", func(t *testing.T) {
		out := NewService(fakeBlast{a: ownedPod}, assetFindingsByID()).WithWorkloads(g, &fakeImageFindings{}).
			Investigate(context.Background(), ownedPod, match, 20)
		require.NotContains(t, out, "workload")
	})
}

func manyPods(n int) []asset.Asset {
	pods := make([]asset.Asset, n)
	for i := range pods {
		pods[i] = ownedPod
		pods[i].ID = fmt.Sprintf("%s-%03d", podID, i)
	}
	return pods
}

func TestInvestigateWorkload_PodsBeyondTheWalkCapAreALowerBound(t *testing.T) {
	g := fakeGraph{pods: manyPods(maxWorkloadPods + 3), reach: []asset.Asset{{ID: "pkg:a", Type: "package"}}}
	ff := &fakeImageFindings{fs: []finding.Finding{{Title: "x", ResourceID: "pkg:a", Severity: finding.SeverityHigh}}}
	out := investigateWorkload(g, ff)
	info := out["workload"].(map[string]any)

	require.Equal(t, maxWorkloadPods+3, info["pods_total"])
	require.Equal(t, true, info["pods_truncated"])
	require.Len(t, info["pods"], maxWorkloadPods)
	require.Equal(t, true, out["blast_radius_truncated"])
	require.Contains(t, out["investigation_summary"], "at least")
	require.Equal(t, true, info["image_findings_count_at_least"])
	require.Equal(t, false, info["exposure_known"], "unwalked pods may carry an exposure edge")

	t.Run("a route found on the workload still stands", func(t *testing.T) {
		g := g
		g.edges = publicLBEdges(t, nil)
		info := workloadInfo(g)
		require.Equal(t, "confirmed", info["internet_exposure"])
		require.Equal(t, false, info["exposure_known"])
	})
}

func TestInvestigateWorkload_ImageFindings(t *testing.T) {
	g := fakeGraph{pods: []asset.Asset{ownedPod}, reach: []asset.Asset{
		{ID: "pkg:a", Type: "package"}, {ID: "pkg:b", Type: "package"},
	}}
	fs := []finding.Finding{
		{ID: "f-low", Title: "low one", Severity: finding.SeverityLow, ResourceID: "pkg:a", Score: 10},
		{ID: "f-crit", Title: "critical one", Severity: finding.SeverityCritical, ResourceID: "pkg:b", Score: 90, MustFixReason: "internet path"},
	}

	t.Run("counts by severity and lists the highest scored, a complete read has no lower bound", func(t *testing.T) {
		ff := &fakeImageFindings{fs: fs}
		info := investigateWorkload(g, ff)["workload"].(map[string]any)
		require.ElementsMatch(t, []string{"pkg:a", "pkg:b"}, ff.ids)
		require.Equal(t, true, info["image_findings_known"])
		require.NotContains(t, info, "image_findings_count_at_least")
		got := info["image_findings"].(map[string]any)
		require.Equal(t, 2, got["total"])
		require.Equal(t, map[string]int{"low": 1, "critical": 1}, got["by_severity"])
		top := got["top"].([]map[string]any)
		require.Equal(t, "critical one", top[0]["title"])
		require.Equal(t, "internet path", top[0]["must_fix_reason"])
	})
	t.Run("a truncated reach makes the findings a lower bound", func(t *testing.T) {
		g := g
		g.reachTrunc = true
		info := investigateWorkload(g, &fakeImageFindings{fs: fs})["workload"].(map[string]any)
		require.Equal(t, true, info["image_findings_known"])
		require.Equal(t, true, info["image_findings_count_at_least"])
	})
	t.Run("a failed read is unknown, not empty", func(t *testing.T) {
		info := investigateWorkload(g, &fakeImageFindings{err: errors.New("clickhouse down")})["workload"].(map[string]any)
		require.Equal(t, false, info["image_findings_known"])
		require.NotContains(t, info, "image_findings")
	})
	t.Run("suppression standing is carried, or stated unknown", func(t *testing.T) {
		rows := []suppress.Suppression{{FindingID: "f-crit", Reason: "accepted", ExpiresAt: time.Now().Add(time.Hour)}}
		svc := func(sp Suppressions) []map[string]any {
			s := NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithWorkloads(g, &fakeImageFindings{fs: fs})
			if sp != nil {
				s = s.WithSuppressions(sp)
			}
			info := s.Investigate(context.Background(), deployment, match, 20)["workload"].(map[string]any)
			return info["image_findings"].(map[string]any)["top"].([]map[string]any)
		}

		known := svc(fakeSuppressions{rows: rows})
		require.Equal(t, true, known[0]["suppression_known"])
		require.Equal(t, true, known[0]["is_suppressed"], "the critical one is suppressed")
		require.Equal(t, false, known[1]["is_suppressed"])

		for _, unknown := range [][]map[string]any{svc(nil), svc(fakeSuppressions{err: errors.New("pg down")})} {
			require.Equal(t, false, unknown[0]["suppression_known"])
			require.NotContains(t, unknown[0], "is_suppressed")
		}
	})
}

// A workload's pods are found by their owner, not by a name that happens to
// contain the workload's: a Job's pod need not be named after the Job.
func TestWorkloadPods_FoundByOwnerIdentity(t *testing.T) {
	job := asset.Asset{ID: "prod/job/shop/batch", Name: "batch", Type: "k8s_job", Region: "prod",
		Metadata: map[string]string{"namespace": "shop"}}
	worker := asset.Asset{ID: "prod/pod/shop/worker-1", Name: "worker-1", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"owner_kind": "Job", "owner_name": "batch", "namespace": "shop"}}
	var filters []asset.Filter
	r := &workloadReader{graph: fakeGraph{pods: []asset.Asset{worker, otherPod}, filters: &filters}}

	pods, total, err := r.pods(context.Background(), job)
	require.NoError(t, err)
	require.Equal(t, []asset.Asset{worker}, pods)
	require.Equal(t, 1, total)
	require.Len(t, filters, 1)
	require.Equal(t, asset.Filter{Type: "k8s_pod", Region: "prod", Search: "/pod/shop/", Limit: podPageSize}, filters[0],
		"the namespace's pods, not a name search")
}

func TestWorkloadPods_Paging(t *testing.T) {
	filler := func(n, from int) []asset.Asset {
		out := make([]asset.Asset, n)
		for i := range out {
			out[i] = otherPod
			out[i].ID = fmt.Sprintf("prod/pod/shop/other-%04d", from+i)
		}
		return out
	}
	t.Run("a pod on a later page is found", func(t *testing.T) {
		pages := 0
		r := &workloadReader{graph: fakeGraph{listFn: func(f asset.Filter) ([]asset.Asset, error) {
			pages++
			if f.Cursor == "" {
				return filler(podPageSize, 0), nil
			}
			return append(filler(3, 1000), ownedPod), nil
		}}}
		pods, total, err := r.pods(context.Background(), deployment)
		require.NoError(t, err)
		require.Equal(t, 2, pages)
		require.Equal(t, []asset.Asset{ownedPod}, pods)
		require.Equal(t, 1, total)
	})
	t.Run("a namespace beyond the page budget is unknown, not no pods", func(t *testing.T) {
		pages := 0
		r := &workloadReader{graph: fakeGraph{listFn: func(asset.Filter) ([]asset.Asset, error) {
			pages++
			return filler(podPageSize, pages*podPageSize), nil
		}}}
		_, _, err := r.pods(context.Background(), deployment)
		require.Error(t, err)
		require.Equal(t, maxPodPages, pages)
	})
	t.Run("a workload without a namespace cannot be listed", func(t *testing.T) {
		bare := deployment
		bare.Metadata = nil
		_, _, err := (&workloadReader{graph: fakeGraph{}}).pods(context.Background(), bare)
		require.Error(t, err)
	})
	t.Run("a failed page is an error", func(t *testing.T) {
		_, _, err := (&workloadReader{graph: fakeGraph{podsErr: errors.New("db down")}}).pods(context.Background(), deployment)
		require.Error(t, err)
	})
}
