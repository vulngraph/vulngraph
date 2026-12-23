package mcp

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// requireFitsWhole asserts a tool result came back whole: one content block,
// no truncation object, and at most frac of the cap, so the bare-notice
// fallback is out of reach for this tool.
func requireFitsWhole(t *testing.T, resp rpcResponse, frac float64) map[string]any {
	t.Helper()
	require.Nil(t, resp.Error)
	content := resp.Result.(map[string]any)["content"].([]any)
	require.Len(t, content, 1, "no truncation notice")
	text := content[0].(map[string]any)["text"].(string)
	require.Less(t, float64(len(text)), frac*maxResultBytes, "the result is %d bytes", len(text))
	out := fencedBody(t, resp)
	require.NotContains(t, out, truncatedKey)
	return out
}

func long(prefix string, n int) string { return prefix + strings.Repeat("x", n-len(prefix)) }

// worstFindingContext is a finding whose every unbounded input is far past
// what the tool lists and whose every text is long.
func worstFindingContext() findingctx.FindingContext {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := finding.Finding{
		ID: long("f-", 64), Title: long("title ", 300), Description: long("advisory ", 4000), Remediation: long("fix ", 4000),
		ResourceID: long("arn:aws:", 200), CheckID: "CVE-2026-00001", Severity: finding.SeverityCritical, DetectedAt: at,
		MustFixReason: long("reason ", 200), Metadata: map[string]string{},
	}
	for i := range 20 {
		f.Metadata[fmt.Sprintf("key_%02d", i)] = long("value ", 500)
	}
	pack := respond.ContextPack{
		Finding: f,
		Blast:   respond.BlastSummary{Count: 5000, Known: true, Truncated: true, ByType: map[string]int{}},
		CVE:     &respond.CVEContext{CVEID: "CVE-2026-00001", EPSSKnown: true, EPSS: 0.9, Advisory: long("advisory ", 1500)},
		SupplyChain: &respond.SupplyChainPath{RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageComplete,
			Running: 3000, ExposureKnown: true, ExposureTier: "possible"},
		Identity: &respond.IdentityLinks{ExecutesAsID: long("arn:aws:iam::", 120)},
		Impact:   respond.ImpactAssessment{DependentsKnown: true, Dependents: 40},
	}
	for i := range 40 {
		pack.Blast.ByType[fmt.Sprintf("type_%02d", i)] = i
	}
	for range 10 { // the pack caps can_assume at its path-hop bound; signals and attached roles are a handful
		pack.Identity.AttachedRoleIDs = append(pack.Identity.AttachedRoleIDs, long("arn:aws:iam::role/", 100))
		pack.Blast.CanAssume = append(pack.Blast.CanAssume, long("role -> role ", 200))
		pack.Impact.Signals = append(pack.Impact.Signals, long("signal ", 150))
	}
	assetID := func(i int) string { return long(fmt.Sprintf("a%03d-", i%100), 120) }
	for i := range 100 { // the finding page's own graph bounds
		pack.Blast.GraphAssets = append(pack.Blast.GraphAssets, respond.AssetRef{ID: assetID(i), Name: long("name ", 80), Type: "ec2_instance", Score: 90})
		pack.Blast.GraphEdges = append(pack.Blast.GraphEdges, respond.EdgeRef{SrcID: assetID(i), DstID: assetID(i + 1), EdgeType: "can_reach"})
	}
	for i := range 10 {
		pack.Blast.TopReachable = append(pack.Blast.TopReachable, respond.AssetRef{ID: long(fmt.Sprintf("t%02d-", i), 120), Name: long("name ", 80), Score: 99})
	}
	for range 15 {
		pack.Peers = append(pack.Peers, respond.PeerSummary{Type: "vulnerability", CheckID: "CVE-2026-00002", Title: long("peer ", 300), Score: 80})
	}
	for i := range 2000 {
		pack.SupplyChain.RepoIDs = append(pack.SupplyChain.RepoIDs, long(fmt.Sprintf("org/repo-%04d-", i), 80))
		pack.SupplyChain.Workloads = append(pack.SupplyChain.Workloads, respond.WorkloadSummary{ID: long(fmt.Sprintf("w%04d-", i), 150), Type: "k8s_deployment"})
	}
	fc := findingctx.FindingContext{ContextPack: pack, ReasoningKnown: true, NotesKnown: true, CodeLinksKnown: true, Narrative: long("story ", 3000),
		Reasoning: &findingctx.Reasoning{Summary: long("plan ", 500), Rationale: long("because ", 4000)}}
	for range 12 {
		fc.Factors = append(fc.Factors, enrich.Factor{Source: "kev", Points: 30, Detail: long("detail ", 200)})
		fc.Reasoning.CoVeConcerns = append(fc.Reasoning.CoVeConcerns, long("concern ", 300))
	}
	for i := range 200 {
		fc.Notes = append(fc.Notes, note.View{ID: fmt.Sprintf("n%03d", i), Body: long("note ", note.MaxBodyRunes), Author: "a@b.example", Status: "confirmed", CreatedAt: at, ExpiresAt: at})
		fc.CodeLinks = append(fc.CodeLinks, findingctx.CodeLink{FindingID: long("f-", 64), Source: "iac", Repo: long("org/", 80), Resource: long("aws_s3_bucket.", 120), File: long("modules/", 150)})
	}
	return fc
}

// With every input past its bound and every text long, a finding's context
// still comes back whole, well under the cap, and says what each bound left out.
func TestGetFindingContext_WorstCaseFitsWellUnderTheCap(t *testing.T) {
	h := NewHandler(fakeAssets{}, fakeFindings{}, fixedFindingCtx{worstFindingContext()}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
	out := requireFitsWhole(t, rpc(t, h, toolCall(t, "get_finding_context", map[string]any{"finding_id": "f1"})), 0.9)
	require.Len(t, out["notes"], maxContextNotes)
	require.Equal(t, true, out["notes_truncated"])
	require.Len(t, out["code_links"], maxContextCodeLinks)
	require.Equal(t, true, out["code_links_truncated"])
	sc := out["supply_chain"].(map[string]any)
	require.Equal(t, true, sc["repo_ids_truncated"])
	require.Equal(t, true, sc["workloads_truncated"])
	blast := out["blast"].(map[string]any)
	require.Len(t, blast["graph_assets"], maxContextGraphAssets)
	require.Equal(t, true, blast["graph_assets_truncated"])
	require.Equal(t, true, blast["graph_edges_truncated"])
	kept := map[string]bool{}
	for _, a := range blast["graph_assets"].([]any) {
		kept[a.(map[string]any)["id"].(string)] = true
	}
	for _, e := range blast["graph_edges"].([]any) {
		require.True(t, kept[e.(map[string]any)["src_id"].(string)] && kept[e.(map[string]any)["dst_id"].(string)], "only edges between listed assets")
	}
}

// worstAssets is a container image with the most tags AWS allows, long
// metadata, and thousands of reachable packages.
type worstAssets struct{ imageAssets }

func (w worstAssets) GetInventory(ctx context.Context, id string) (asset.Asset, error) {
	a, err := w.imageAssets.GetInventory(ctx, id)
	a.Tags, a.Metadata = map[string]string{}, map[string]string{}
	for i := range 50 {
		a.Tags[long(fmt.Sprintf("tag-%02d-", i), 128)] = long("value ", 256)
	}
	for i := range 30 {
		a.Metadata[fmt.Sprintf("meta_%02d", i)] = long("value ", 256)
	}
	return a, err
}

func (w worstAssets) FixLocation(context.Context, asset.Asset, []string) (asset.FixLocation, error) {
	fl := asset.FixLocation{Known: true, Truncated: true}
	for i := range asset.MaxFixRepoCandidates {
		fl.Repos = append(fl.Repos, asset.FixRepo{Repo: long(fmt.Sprintf("org/repo-%d-", i), 100), Path: long("infra/", 200), Confidence: "high", Codeowners: "found", Team: "payments"})
	}
	return fl, nil
}

// manyImageLocations honours the requested limit the way the repository does,
// with a full set of workloads and owners on each image.
type manyImageLocations struct{}

func (manyImageLocations) Locations(_ context.Context, id string, f asset.LocationsFilter) (asset.Locations, error) {
	out := asset.Locations{AssetID: id, Truncated: true, OtherRunnersKnown: true}
	for i := range f.Limit {
		img := asset.InstalledImage{ID: long(fmt.Sprintf("img-%02d-", i), 120), Repository: long("registry.example/", 120), Tag: "2026.12.1",
			Digest: "sha256:" + strings.Repeat("a", 64), AccountID: "111122223333", Region: "eu-west-1", InRegistry: true, RunningCount: 400, RunningKnown: true}
		for j := range 10 {
			img.Running = append(img.Running, asset.RunningWorkload{ID: long(fmt.Sprintf("pod-%d-", j), 150), Type: "k8s_pod", Name: long("pod ", 80), Cluster: long("cluster ", 60), Namespace: "payments"})
		}
		for j := range 5 {
			img.Owners = append(img.Owners, asset.ImageOwner{ID: long(fmt.Sprintf("repo-%d-", j), 100), Name: long("org/", 80), Provenance: long("defined_in ", 60), Confidence: "high"})
		}
		out.Images = append(out.Images, img)
	}
	return out, nil
}

// A container image at every bound still comes back whole and well under the cap.
func TestGetAssetContext_WorstCaseFitsWellUnderTheCap(t *testing.T) {
	h := NewHandler(worstAssets{imageAssets{packages: 5000}}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithPackageFindings(rollupFindings{}).WithLocations(manyImageLocations{})
	out := requireFitsWhole(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "img-1"}), 0.9)
	require.Len(t, out["reachable"], maxContextReachable)
	require.Equal(t, true, out["reachable_truncated"])
	require.Equal(t, reachableRestHint, out["reachable_rest"], "the result says where the rest are")
	loc := out["locations"].(map[string]any)
	images := loc["images"].([]any)
	require.Len(t, images, maxContextLocationImages)
	require.Len(t, images[0].(map[string]any)["running"], maxContextRunningShown)
	require.EqualValues(t, 400, images[0].(map[string]any)["running_count"], "the count covers every workload")
}
