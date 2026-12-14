package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

type evidenceInventory struct {
	assets []asset.Asset
	edges  []asset.Edge
}

func (i evidenceInventory) ListAll(context.Context, asset.SyncProjection) (asset.AssetSyncResult, error) {
	return asset.AssetSyncResult{Assets: i.assets}, nil
}
func (i evidenceInventory) AllEdges(context.Context, asset.SyncProjection) (asset.EdgeSyncResult, error) {
	return asset.EdgeSyncResult{Edges: i.edges}, nil
}
func (i evidenceInventory) VerifyDepartedAssets(context.Context, []string) (map[string]bool, error) {
	return nil, nil
}

// The CNAPPgoat parse-url VM scenario names this CVE. GHSA-7f3x-x4pr-wqhj
// gives 6.0.1 as the first fixed npm version.
type parseURLAdvisory struct{}

func (parseURLAdvisory) VulnsFor(_ context.Context, packages []imagevuln.Package) (map[imagevuln.Package][]imagevuln.Vuln, error) {
	hits := map[imagevuln.Package][]imagevuln.Vuln{}
	for _, p := range packages {
		if p.Ecosystem == "npm" && p.Name == "parse-url" && p.Version == "6.0.0" {
			hits[p] = []imagevuln.Vuln{{CheckID: "CVE-2022-2216", FixedVersion: "6.0.1"}}
		}
	}
	return hits, nil
}

// Exercise the installed-package scanner and the production MCP graph reader.
// Advisory responses and collected workload observations are fixed inputs.
func TestAgentDistinguishesCachedVulnerableImageFromWorkloadUse(t *testing.T) {
	ctx := t.Context()
	inv := evidenceInventory{}
	var images []collect.RunningImage
	for n, v := range []string{"6.0.0", "6.0.1"} {
		root := t.TempDir()
		dir := filepath.Join(root, "app/node_modules/parse-url")
		require.NoError(t, os.MkdirAll(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(fmt.Sprintf(`{"name":"parse-url","version":%q}`, v)), 0600))
		im := collect.RunningImage{Ref: "registry.example/app:stable", Digest: "sha256:" + strings.Repeat(fmt.Sprint(n+1), 64)}
		images = append(images, im)
		img := collect.ImageAsset(im, asset.ProviderAWS, "eu-west-1", "fixture", time.Now())
		res, err := imagevuln.New(imagevuln.LocalImageSource{Root: root}, parseURLAdvisory{}).ScanImage(ctx, im.Digest, im.Ref)
		require.NoError(t, err)
		expectedPkg := "pkg:npm/parse-url@" + v
		var linked, matched bool
		for _, e := range res.Edges {
			if e.SrcID == img.ID && e.EdgeType == "runs_package" && e.DstID == expectedPkg {
				linked = true
			}
		}
		for _, f := range res.Findings {
			if f.CheckID == "CVE-2022-2216" {
				require.Equal(t, expectedPkg, f.ResourceID)
				matched = true
			}
		}
		require.True(t, linked)
		require.Equal(t, n == 0, matched)
		inv.assets = append(inv.assets, img)
	}
	for _, host := range []struct{ id, kind string }{{"cached", "ec2_instance"}, {"live", "ecs_service"}, {"patched", "ecs_service"}} {
		inv.assets = append(inv.assets, asset.Asset{ID: host.id, Type: host.kind, Provider: asset.ProviderAWS})
	}
	inv.edges = []asset.Edge{
		{SrcID: "cached", SrcType: "ec2_instance", DstID: collect.ImageAssetID(images[0].Digest), DstType: "container_image", EdgeType: "holds_image"},
		collect.RunsImageEdge("live", "ecs_service", images[0]), collect.RunsImageEdge("patched", "ecs_service", images[1]),
	}
	svc, err := graphstore.Open(64, 0, "")
	require.NoError(t, err)
	t.Cleanup(func() { svc.Close() })
	h := cypherHandler(svc)
	require.NoError(t, svc.SyncFromSources(ctx, 1, inv, inv, nil))
	query := func(rel string) []string {
		q := fmt.Sprintf("MATCH (w:Asset)-[:%s]->(i:Asset) WHERE i.id = '%s' RETURN w.id AS workload", rel, collect.ImageAssetID(images[0].Digest))
		resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": q}))
		require.Nil(t, resp.Error)
		body := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(resultText(t, resp)), promptfence.Open), promptfence.Close)
		var result explore.Result
		require.NoError(t, json.Unmarshal([]byte(body), &result))
		var ids []string
		for _, r := range result.Rows {
			id, ok := r["workload"].(string)
			require.True(t, ok, "expected workload ID in row %v", r)
			ids = append(ids, id)
		}
		return ids
	}
	require.Equal(t, []string{"live"}, query("RunsImageAsset"))
	require.Equal(t, []string{"cached"}, query("HoldsImage"))
	inv.edges[1] = collect.RunsImageEdge("live", "ecs_service", images[1])
	require.NoError(t, svc.SyncFromSources(ctx, 2, inv, inv, nil))
	require.Empty(t, query("RunsImageAsset"))
	require.Equal(t, []string{"cached"}, query("HoldsImage"))
}
