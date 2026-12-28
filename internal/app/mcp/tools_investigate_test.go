package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

// fakeResolver resolves one known identifier and fails the rest with err.
type fakeResolver struct {
	a   asset.Asset
	id  string
	err error
}

func (f fakeResolver) ResolveOne(_ context.Context, identifier string) (asset.Asset, alertctx.Match, error) {
	if f.err != nil {
		return asset.Asset{}, alertctx.Match{}, f.err
	}
	if identifier != f.id {
		return asset.Asset{}, alertctx.Match{}, alertctx.ErrUnresolved
	}
	return f.a, alertctx.Match{AssetID: f.a.ID, MatchType: alertctx.MatchID, Confidence: alertctx.ConfExact}, nil
}

// fixedAsset answers the blast walk for one asset, or fails it.
type fixedAsset struct {
	a        asset.Asset
	blastErr error
}

func (f fixedAsset) GetInventory(context.Context, string) (asset.Asset, error) { return f.a, nil }
func (f fixedAsset) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	if f.blastErr != nil {
		return asset.BlastRadius{}, f.blastErr
	}
	return asset.BlastRadius{SeedID: f.a.ID, Assets: []asset.Asset{f.a, {ID: "reach-1"}}, Truncated: true}, nil
}

func (f fixedAsset) FixLocation(context.Context, asset.Asset, []string) (asset.FixLocation, error) {
	return asset.FixLocation{Known: true}, nil
}

// List would be the old ILIKE fallback; investigate_resource must never call it.
func (f fixedAsset) List(context.Context, asset.Filter) ([]asset.Asset, error) {
	panic("investigate_resource must not search assets by substring")
}

// filterAwareFindings answers List by exact ResourceID + Source, the way the CH
// repo does, so a test can tell an ID-keyed query from a name-keyed one.
type filterAwareFindings struct {
	byKey  map[string][]finding.Finding // keyed "<resource_id>|<source>"
	errFor string                       // a Source whose read fails
	called []finding.Filter
}

func (*filterAwareFindings) ScoreOrderMoved(context.Context, finding.Filter) (bool, error) {
	return false, nil
}

func (f *filterAwareFindings) List(_ context.Context, flt finding.Filter) ([]finding.Finding, error) {
	f.called = append(f.called, flt)
	if f.errFor != "" && flt.Source == f.errFor {
		return nil, errors.New("clickhouse down")
	}
	return f.byKey[flt.ResourceID+"|"+flt.Source], nil
}

func investigateHandler(r ResourceResolver, assets AssetReader, findings FindingLister) *Handler {
	return newHandler().WithResourceResolver(r, assetctx.NewService(assets, findings))
}

func investigateText(t *testing.T, h *Handler, identifier string) string {
	t.Helper()
	resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate_resource","arguments":{"identifier":"`+identifier+`"}}}`)
	require.Nil(t, resp.Error)
	return resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
}

func TestInvestigateResource_FullFindingsWithoutCountAreLowerBound(t *testing.T) {
	a := asset.Asset{ID: "seed", Type: "s3_bucket"}
	rows := make([]finding.Finding, 100)
	for i := range rows {
		rows[i] = finding.Finding{ID: "finding", ResourceID: a.ID}
	}
	h := investigateHandler(fakeResolver{a: a, id: a.ID}, fixedAsset{a: a}, &filterAwareFindings{byKey: map[string][]finding.Finding{"seed|": rows}})
	out := decodeFenced(t, callTool(t, viewerCtx(), h, "investigate_resource", map[string]any{"identifier": a.ID}))
	require.Equal(t, true, out["findings_count_at_least"])
}

func TestInvestigateResource_ResolvesExactly(t *testing.T) {
	a := asset.Asset{ID: "i-abc123", Name: "web", Type: "ec2_instance"}
	h := investigateHandler(fakeResolver{a: a, id: "i-abc123"}, fixedAsset{a: a}, &filterAwareFindings{})
	text := investigateText(t, h, "i-abc123")
	require.Contains(t, text, `"confidence":"exact"`)
	require.Contains(t, text, `"blast_radius_known":true`)
	require.Contains(t, text, `"blast_radius_count":1`, "the seed is not part of its own blast radius")
	require.Contains(t, text, `"blast_radius_truncated":true`)
	require.Contains(t, text, "blast radius reaches at least 1 assets")
	require.Contains(t, text, `"findings_known":true`)
}

// A findings list cut to fit the response cap says how to read the findings
// it dropped: by resource with list_findings, not with max_blast_radius,
// which bounds nothing about findings.
func TestInvestigateResource_TruncatedFindingsNameHowToReadThem(t *testing.T) {
	a := asset.Asset{ID: "example-org/repo", Name: "repo", Type: "github_repo"}
	fs := make([]finding.Finding, 60)
	for i := range fs {
		fs[i] = finding.Finding{ID: strings.Repeat("f", 8) + string(rune('A'+i%26)) + string(rune('a'+i/26)),
			ResourceID: a.ID, Description: strings.Repeat("x", 3000)}
	}
	h := investigateHandler(fakeResolver{a: a, id: a.ID}, fixedAsset{a: a},
		&filterAwareFindings{byKey: map[string][]finding.Finding{a.ID + "|": fs}})
	text := investigateText(t, h, a.ID)
	require.Contains(t, text, `"response_truncated"`)
	// The result is JSON, whose encoder escapes < and >: read the advice decoded.
	body := strings.TrimSuffix(strings.TrimPrefix(text, "<<<UNTRUSTED>>>"), "<<<END UNTRUSTED>>>")
	var decoded struct {
		ResponseTruncated struct {
			HowToPage string `json:"how_to_page"`
		} `json:"response_truncated"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &decoded))
	require.Contains(t, decoded.ResponseTruncated.HowToPage, "list_findings resource_id=<asset.id from this result>")
	require.Contains(t, text, `"findings_count":60`)
	require.Contains(t, text, "60 findings (", "the summary counts every finding, not the kept ones")
}

// An identifier that names no single asset is an explicit error the client
// can act on — never the first substring match.
func TestInvestigateResource_AmbiguousOrUnresolvedIsAnError(t *testing.T) {
	for _, err := range []error{
		alertctx.ErrUnresolved,
		fmtErr(alertctx.ErrAmbiguous),
	} {
		h := investigateHandler(fakeResolver{err: err}, fixedAsset{}, &filterAwareFindings{})
		resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate_resource","arguments":{"identifier":"prod"}}}`)
		require.NotNil(t, resp.Error)
		require.Equal(t, codeInvalidParams, resp.Error.Code, err.Error())
	}

	h := investigateHandler(fakeResolver{err: fmtErr(alertctx.ErrLookupFailed)}, fixedAsset{}, &filterAwareFindings{})
	resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate_resource","arguments":{"identifier":"prod"}}}`)
	requireToolError(t, resp)

	resp = rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate_resource","arguments":{}}}`)
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
}

func fmtErr(err error) error { return errors.Join(err, errors.New("detail")) }

// list_findings rows use the REST finding keys (snake_case) and carry the
// enrichment state and suppression fields; without a suppression source they are marked unmeasured.
func TestToolsCall_ListFindingsRowsAreSnakeCaseWithSuppressionFields(t *testing.T) {
	call := func(h *Handler) map[string]any {
		t.Helper()
		resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_findings","arguments":{}}}`)
		require.Nil(t, resp.Error)
		text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
		var page struct {
			Findings []map[string]any `json:"findings"`
		}
		require.NoError(t, json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(text, promptfence.Open), promptfence.Close)), &page))
		require.Len(t, page.Findings, 1)
		return page.Findings[0]
	}

	unwired := call(newHandler())
	require.Equal(t, "f1", unwired["id"])
	require.Equal(t, "aws-ec2-public-ip", unwired["check_id"])
	require.Equal(t, "never_enriched", unwired["enrichment_state"])
	require.Nil(t, unwired["enriched_at"])
	require.Equal(t, false, unwired["suppression_known"])
	require.NotContains(t, unwired, "is_suppressed", "an unmeasured standing is not asserted")
	require.NotContains(t, unwired, "exception_expired")

	until := time.Now().Add(time.Hour)
	svc := assetctx.NewService(fixedAsset{}, &filterAwareFindings{}).WithSuppressions(fakeSuppressions{
		rows: []suppress.Suppression{{FindingID: "f1", Reason: "accepted", SuppressedBy: "ana", ExpiresAt: until}},
	})
	wired := call(newHandler().WithFindingAnnotator(svc))
	require.Equal(t, "f1", wired["id"])
	require.Equal(t, "aws-ec2-public-ip", wired["check_id"])
	require.Equal(t, true, wired["suppression_known"])
	require.Equal(t, true, wired["is_suppressed"])
	require.Equal(t, false, wired["exception_expired"])
	require.Equal(t, "accepted", wired["suppression"].(map[string]any)["reason"])
}

// fakeSuppressions serves fixed suppression rows; a row is expired when its
// expiry has passed.
type fakeSuppressions struct {
	rows []suppress.Suppression
	err  error
}

func (f fakeSuppressions) ByFindingIDs(context.Context, []string) ([]suppress.Suppression, error) {
	return f.rows, f.err
}
func (fakeSuppressions) ExpiredNow(s suppress.Suppression) bool { return s.Expired(time.Now()) }

// investigate_resource is shaped by snake_case response structs: the asset is
// the get_asset_context block, never the domain struct with its Go field names,
// and the credentials a collector stamped on it stay off the wire.
func TestInvestigateResource_WireShapeIsSnakeCaseWithoutCredentials(t *testing.T) {
	a := asset.Asset{ID: "i-abc123", Name: "web", Type: "ec2_instance", Metadata: map[string]string{
		"instance_id": "i-abc123", asset.MetaUserDataSecrets: "private-key:aaaa", asset.MetaPlaintextEnv: "DB_PASSWORD",
	}}
	h := investigateHandler(fakeResolver{a: a, id: "i-abc123"}, fixedAsset{a: a}, &filterAwareFindings{})
	out := fencedBody(t, callTool(t, viewerCtx(), h, "investigate_resource", map[string]any{"identifier": "i-abc123"}))
	requireSnakeCaseKeys(t, out, "$")

	block := out["asset"].(map[string]any)
	require.Equal(t, "i-abc123", block["id"])
	require.Equal(t, false, block["risk_known"], "no risk source is wired: finding_count is unmeasured, never 0")
	meta := block["metadata"].(map[string]any)
	require.Equal(t, "i-abc123", meta["instance_id"])
	for _, k := range asset.CredentialMetadataKeys {
		require.NotContains(t, meta, k)
	}
	reach := out["blast_radius_assets"].([]any)
	require.Len(t, reach, 1)
	require.Equal(t, "reach-1", reach[0].(map[string]any)["id"])
	require.NotContains(t, reach[0], "metadata")
	require.NotContains(t, reach[0], "Metadata")
}
