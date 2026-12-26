package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// bigRoleLister answers one IAM role whose inline policy alone is over the
// response cap, with a next page behind it.
type bigRoleLister struct{ fakeLister }

func (*bigRoleLister) Page(context.Context, asset.ListRequest) (asset.Page, error) {
	return asset.Page{NextCursor: "next", Items: []asset.ListedAsset{{Asset: bigRole()}}}, nil
}

func bigRole() asset.Asset {
	return asset.Asset{ID: "arn:aws:iam::111111111111:role/Example", Name: "Example", Type: "iam_role",
		Metadata: map[string]string{"inline_policies": strings.Repeat("x", maxResultBytes+10_000), "path": "/"}}
}

// An asset whose metadata is over the cap used to be unreadable by any tool
// and stopped list_assets paging at its row (entry_over_cap, next_cursor
// dropped): its largest metadata values are left out and named instead.
func TestListAssets_OverCapMetadataIsTrimmedAndPagingContinues(t *testing.T) {
	out := fencedBody(t, rpcCtx(t, viewerCtx(), listAssetsHandler(&bigRoleLister{}), toolCall(t, "list_assets", map[string]any{"limit": 1})))
	assert.NotContains(t, out, truncatedKey)
	assert.Equal(t, "next", out["next_cursor"])
	row := out["items"].([]any)[0].(map[string]any)
	assert.Equal(t, map[string]any{"path": "/"}, row["metadata"])
	assert.Equal(t, map[string]any{bigRole().ID: []any{"inline_policies"}}, out["metadata_omitted"])
}

func TestAssetDetail_OverCapMetadataIsTrimmed(t *testing.T) {
	h := listAssetsHandler(&fakeLister{})
	d := h.assetDetail(viewerCtx(), bigRole())
	assert.Equal(t, []string{"inline_policies"}, d.MetadataOmitted)
	assert.Equal(t, map[string]string{"path": "/"}, d.Metadata)
}

func TestTrimMetadata(t *testing.T) {
	small := map[string]string{"a": "1"}
	got, omitted := trimMetadata(small, 10)
	require.Equal(t, small, got)
	require.Nil(t, omitted)

	m := map[string]string{"big": strings.Repeat("x", 20), "mid": strings.Repeat("y", 10), "s": "z"}
	got, omitted = trimMetadata(m, 15)
	assert.Equal(t, map[string]string{"mid": strings.Repeat("y", 10), "s": "z"}, got)
	assert.Equal(t, []string{"big"}, omitted)
	assert.Len(t, m, 3, "the input is not modified")
}
