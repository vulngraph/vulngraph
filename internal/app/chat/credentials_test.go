package chat

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// credentialFP is the fingerprint every credential key below carries; it must
// appear in no tool output. Built at run time so no scanner reads it as a key.
var credentialFP = "fp-" + strings.Repeat("x", 13)

func credentialedAsset(id string) asset.Asset {
	meta := map[string]string{"instance_id": id}
	for _, k := range asset.CredentialMetadataKeys {
		meta[k] = "private-key:" + credentialFP
	}
	return asset.Asset{ID: id, Name: "web", Type: "ec2_instance", Metadata: meta}
}

// credentialedDeps answers every read with an asset carrying every credential key.
type credentialedDeps struct{ fakeDeps }

func (credentialedDeps) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	return credentialedAsset(id), nil
}

func (credentialedDeps) BlastRadius(_ context.Context, id string, _ int) (asset.BlastRadius, error) {
	return asset.BlastRadius{SeedID: id, Assets: []asset.Asset{credentialedAsset(id), credentialedAsset("reach-1")}}, nil
}

func (credentialedDeps) ResolveOne(_ context.Context, id string) (asset.Asset, alertctx.Match, error) {
	return credentialedAsset(id), alertctx.Match{AssetID: id}, nil
}

func (credentialedDeps) Context(_ context.Context, id string) (findingctx.FindingContext, error) {
	return findingctx.FindingContext{ContextPack: respond.ContextPack{Finding: finding.Finding{ID: id}}}, nil
}

type credentialedSearch struct{}

func (credentialedSearch) List(context.Context, asset.Filter) ([]asset.Asset, error) {
	return []asset.Asset{credentialedAsset("i-1")}, nil
}

// No chat tool hands the model the credential metadata a collector stamped on
// an asset: every tool is called with arguments that reach its read.
func TestNoChatToolServesCredentialMetadata(t *testing.T) {
	deps := credentialedDeps{}
	svc := NewService(nil, deps, deps, deps).
		WithConnectors(deps).
		WithCypher(deps).
		WithInvestigation(deps, assetctx.NewService(deps, deps)).
		WithAssetSearch(credentialedSearch{}).
		WithFindingContext(deps)
	input := `{"id":"i-1","identifier":"i-1","query":"web","finding_id":"f1","resource_id":"i-1"}`
	called := 0
	for _, tool := range svc.toolDefs() {
		out, _ := svc.callTool(context.Background(), tool.Name, input)
		called++
		require.NotContains(t, out, credentialFP, tool.Name)
		for _, k := range asset.CredentialMetadataKeys {
			require.Falsef(t, strings.Contains(out, `"`+k+`"`), "%s serves %s", tool.Name, k)
		}
	}
	require.GreaterOrEqual(t, called, 7)

	out, isErr := svc.callTool(context.Background(), "get_asset", input)
	require.False(t, isErr, out)
	require.Contains(t, out, `"instance_id"`, "the asset's other metadata is served")
	require.Contains(t, out, `"risk_known":false`)
	require.NotContains(t, out, `"Metadata"`, "the response struct, never the domain asset")

	out, isErr = svc.callTool(context.Background(), "get_finding_context", input)
	require.False(t, isErr, out)
	require.Contains(t, out, `"id":"f1"`)
	require.NotContains(t, out, `"ContextPack"`, "the GET /api/findings/{id} response, never the domain context")
}
