package assetctx

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const (
	deployID = "prod/deployment/shop/payments-api"
	podID    = "prod/pod/shop/payments-api-6b8f-x1"
)

var (
	deployment = asset.Asset{ID: deployID, Name: "payments-api", Type: "k8s_deployment", Region: "prod"}
	ownedPod   = asset.Asset{ID: podID, Name: "payments-api-6b8f-x1", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"owner_kind": "Deployment", "owner_name": "payments-api", "namespace": "shop"}}
	otherPod = asset.Asset{ID: "prod/pod/shop/payments-api-batch-0", Name: "payments-api-batch-0", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"owner_kind": "StatefulSet", "owner_name": "payments-api-batch", "namespace": "shop"}}
)

// fakeGraph answers the walks a workload investigation makes.
type fakeGraph struct {
	pods     []asset.Asset
	podsErr  error
	inbound  []asset.Asset
	inErr    error
	internet map[string]bool // route ids with an internet path
	reach    []asset.Asset
	reachErr error
	outReach []asset.Asset // what a plain outward walk of a pod finds
	outErr   error
	outTrunc bool
}

func (f fakeGraph) BlastRadius(_ context.Context, seed string, _ int) (asset.BlastRadius, error) {
	if f.reachErr != nil {
		return asset.BlastRadius{}, f.reachErr
	}
	return asset.BlastRadius{SeedID: seed, Assets: append([]asset.Asset{{ID: seed}}, f.reach...)}, nil
}

func (f fakeGraph) BlastRadiusDir(_ context.Context, seed string, _ int, dir asset.Direction) (asset.BlastRadius, error) {
	if dir == asset.DirIn {
		if f.inErr != nil {
			return asset.BlastRadius{}, f.inErr
		}
		return asset.BlastRadius{SeedID: seed, Assets: append([]asset.Asset{{ID: seed}}, f.inbound...)}, nil
	}
	if f.outErr != nil {
		return asset.BlastRadius{}, f.outErr
	}
	br := asset.BlastRadius{SeedID: seed, Assets: []asset.Asset{{ID: seed}}, Truncated: f.outTrunc}
	if seed == podID {
		br.Assets = append(br.Assets, f.outReach...)
		for _, x := range f.outReach {
			br.Edges = append(br.Edges, asset.Edge{SrcID: seed, DstID: x.ID, EdgeType: "can_access"})
		}
	}
	if f.internet[seed] {
		br.Assets = append(br.Assets, asset.Asset{ID: "internet", Type: "internet"})
	}
	return br, nil
}

func (f fakeGraph) List(context.Context, asset.Filter) ([]asset.Asset, error) {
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

func TestInvestigateWorkload(t *testing.T) {
	ingress := asset.Asset{ID: "prod/ingress/shop/payments-api/pay.example.net", Type: "k8s_ingress", Domain: "pay.example.net"}
	service := asset.Asset{ID: "prod/service/shop/payments-api", Type: "k8s_service"}
	reach := []asset.Asset{
		{ID: "pkg:deb/debian/libxml2@2.9", Type: "package"},
		{ID: "prod/namespace/shop/serviceaccount/payments", Type: "k8s_service_account"},
		{ID: "prod/clusterrole/payments-secrets-reader", Type: "k8s_cluster_role"},
	}
	g := fakeGraph{
		pods: []asset.Asset{ownedPod, otherPod}, inbound: []asset.Asset{service, ingress},
		internet: map[string]bool{ingress.ID: true}, reach: reach,
	}

	t.Run("the reach comes from the pods, identity before packages", func(t *testing.T) {
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, true, out["blast_radius_known"])
		require.Equal(t, 3, out["blast_radius_count"])
		assets := out["blast_radius_assets"].([]asset.Asset)
		require.Equal(t, "package", assets[len(assets)-1].Type)
		require.Equal(t, []string{podID}, out["workload"].(map[string]any)["pods"], "only pods owned by this workload")
		require.Contains(t, out["investigation_summary"], "blast radius reaches 3 assets")
	})
	t.Run("an ingress with an internet path makes the workload internet-facing", func(t *testing.T) {
		info := investigateWorkload(g, &fakeImageFindings{})["workload"].(map[string]any)
		require.Equal(t, true, info["exposure_known"])
		require.Equal(t, true, info["internet_facing"])
		require.Equal(t, []map[string]string{{"id": ingress.ID, "type": "k8s_ingress", "host": "pay.example.net"}}, info["internet_routes"])
	})
	t.Run("routes without an internet path are known and not exposed", func(t *testing.T) {
		g := g
		g.internet = nil
		info := investigateWorkload(g, &fakeImageFindings{})["workload"].(map[string]any)
		require.Equal(t, true, info["exposure_known"])
		require.Equal(t, false, info["internet_facing"])
	})
	t.Run("an unreadable inbound walk leaves exposure unknown", func(t *testing.T) {
		g := g
		g.inErr = errors.New("clickhouse down")
		info := investigateWorkload(g, &fakeImageFindings{})["workload"].(map[string]any)
		require.Equal(t, false, info["exposure_known"])
		require.NotContains(t, info, "internet_facing")
	})
	t.Run("an unreadable pod list leaves the reach unknown, not zero", func(t *testing.T) {
		g := g
		g.podsErr = errors.New("clickhouse down")
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, false, out["blast_radius_known"])
		require.NotContains(t, out, "blast_radius_count")
		require.Equal(t, false, out["workload"].(map[string]any)["pods_known"])
		require.Contains(t, out["investigation_summary"], "blast radius unavailable")
	})
	t.Run("a failed pod walk leaves the reach unknown", func(t *testing.T) {
		g := g
		g.reachErr = errors.New("clickhouse down")
		require.Equal(t, false, investigateWorkload(g, &fakeImageFindings{})["blast_radius_known"])
	})
	t.Run("a pod that left the inventory is skipped, not a failure", func(t *testing.T) {
		g := g
		g.reachErr = fmt.Errorf("BlastRadius: seed: %w", asset.ErrNotFound)
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, true, out["blast_radius_known"])
		require.Equal(t, 0, out["blast_radius_count"])
	})
	t.Run("a workload with no pods has a known empty reach", func(t *testing.T) {
		g := g
		g.pods = nil
		out := investigateWorkload(g, &fakeImageFindings{})
		require.Equal(t, true, out["blast_radius_known"])
		require.Equal(t, 0, out["blast_radius_count"])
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

func TestInvestigateWorkload_ImageFindings(t *testing.T) {
	g := fakeGraph{pods: []asset.Asset{ownedPod}, reach: []asset.Asset{
		{ID: "pkg:a", Type: "package"}, {ID: "pkg:b", Type: "package"},
	}}
	fs := []finding.Finding{
		{Title: "low one", Severity: finding.SeverityLow, ResourceID: "pkg:a", Score: 10},
		{Title: "critical one", Severity: finding.SeverityCritical, ResourceID: "pkg:b", Score: 90, MustFixReason: "internet path"},
	}

	t.Run("counts by severity and lists the highest scored", func(t *testing.T) {
		ff := &fakeImageFindings{fs: fs}
		info := investigateWorkload(g, ff)["workload"].(map[string]any)
		require.ElementsMatch(t, []string{"pkg:a", "pkg:b"}, ff.ids)
		require.Equal(t, true, info["image_findings_known"])
		got := info["image_findings"].(map[string]any)
		require.Equal(t, 2, got["total"])
		require.Equal(t, map[string]int{"low": 1, "critical": 1}, got["by_severity"])
		top := got["top"].([]map[string]any)
		require.Equal(t, "critical one", top[0]["title"])
		require.Equal(t, "internet path", top[0]["must_fix_reason"])
	})
	t.Run("a failed read is unknown, not empty", func(t *testing.T) {
		info := investigateWorkload(g, &fakeImageFindings{err: errors.New("clickhouse down")})["workload"].(map[string]any)
		require.Equal(t, false, info["image_findings_known"])
		require.NotContains(t, info, "image_findings")
	})
}

// A pod search that fills its page may have crowded the workload's own pods
// out, so the reach is unknown, never "reaches nothing".
func TestInvestigateWorkload_FullPodPageIsUnknownReach(t *testing.T) {
	crowd := make([]asset.Asset, podSearchLimit)
	for i := range crowd {
		crowd[i] = otherPod
	}
	out := investigateWorkload(fakeGraph{pods: crowd}, &fakeImageFindings{})
	require.Equal(t, false, out["blast_radius_known"])
	require.NotContains(t, out, "blast_radius_count")
	require.Equal(t, false, out["workload"].(map[string]any)["pods_known"])
}
