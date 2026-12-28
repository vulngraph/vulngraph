package mcp

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type checkLister struct {
	checks []string
	err    error
	got    finding.Filter
}

func (*checkLister) ScoreOrderMoved(context.Context, finding.Filter) (bool, error) {
	return false, nil
}

func (l *checkLister) List(_ context.Context, f finding.Filter) ([]finding.Finding, error) {
	l.got = f
	var out []finding.Finding
	for i, c := range l.checks {
		out = append(out, finding.Finding{ID: fmt.Sprintf("f%d", i), CheckID: c})
	}
	return out, l.err
}

type recordingPrecedents struct {
	asked []string
	set   codefix.PrecedentSet
	scope bool
}

func (r *recordingPrecedents) PrecedentsFor(ctx context.Context, checkID, _, _ string) codefix.PrecedentSet {
	r.asked = append(r.asked, checkID)
	_, r.scope = estatescope.From(ctx)
	return r.set
}

// inAccount is an assets reader whose asset is in account 111.
type inAccount struct{ fakeAssets }

func (inAccount) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	return asset.Asset{ID: id, Name: "web", Type: "ec2_instance", AccountID: "111"}, nil
}

func assetContext(t *testing.T, ctx context.Context, h *Handler) string {
	t.Helper()
	resp := rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"i-1"}}}`)
	require.Nil(t, resp.Error)
	return resultText(t, resp)
}

func TestGetAssetContext_PrecedentsPerCheckAsLeads(t *testing.T) {
	lister := &checkLister{checks: []string{"sg-open-ssh", "s3-public", "sg-open-ssh"}}
	rec := &recordingPrecedents{set: codefix.PrecedentSet{Known: true, Items: []codefix.Precedent{{Channel: codefix.ChannelExecutor, Action: "aws.revoke_sg_ingress"}}}}
	h := NewHandler(fakeAssets{}, lister, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithPrecedents(rec)
	text := assetContext(t, adminCtx(), h)
	assert.Equal(t, []string{"sg-open-ssh", "s3-public"}, rec.asked, "each distinct check once")
	assert.Equal(t, "i-1", lister.got.ResourceID, "the asset's own findings")
	for _, want := range []string{`"code_fix_precedents"`, `"check_id":"sg-open-ssh"`, `"use":"lead"`, "previously fixed like this", "aws.revoke_sg_ingress"} {
		assert.Contains(t, text, want)
	}
}

func TestGetAssetContext_PrecedentsAreBoundedAndUnknownWhenUnread(t *testing.T) {
	var many []string
	for i := 0; i < 20; i++ {
		many = append(many, fmt.Sprintf("check-%d", i))
	}
	rec := &recordingPrecedents{set: codefix.PrecedentSet{Known: true}}
	h := NewHandler(fakeAssets{}, &checkLister{checks: many}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithPrecedents(rec)
	assetContext(t, adminCtx(), h)
	assert.Len(t, rec.asked, maxContextChecks)

	h = NewHandler(fakeAssets{}, &checkLister{err: errors.New("db down")}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithPrecedents(rec)
	text := assetContext(t, adminCtx(), h)
	assert.Contains(t, text, `"known":false`, "findings that cannot be read are not 'no precedent'")
	assert.NotContains(t, text, "db down")

	rec = &recordingPrecedents{set: codefix.PrecedentSet{Reason: "precedents could not be read"}}
	h = NewHandler(fakeAssets{}, &checkLister{checks: []string{"c"}}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithPrecedents(rec)
	text = assetContext(t, adminCtx(), h)
	assert.Contains(t, text, "precedents could not be read")
}

func TestPrecedents_TruncatedAtEitherLimit(t *testing.T) {
	for _, tc := range []struct {
		checks    []string
		truncated bool
	}{
		{[]string{"a", "b"}, false},
		{[]string{"a", "b", "c", "d", "e", "f"}, true},
		{make([]string, 100), true},
	} {
		out := map[string]any{}
		h := newHandler().WithPrecedents(&recordingPrecedents{})
		h.addPrecedents(context.Background(), out, asset.Asset{ID: "a"}, &checkLister{checks: tc.checks})
		require.Equal(t, tc.truncated, out["code_fix_precedents"].(map[string]any)["truncated"])
	}
}

func TestGetAssetContext_NoPrecedentsKeyWhenTheFlowIsOff(t *testing.T) {
	assert.NotContains(t, assetContext(t, adminCtx(), newHandler()), "code_fix_precedents")
}

func TestGetAssetContext_APrecedentLookupCarriesTheCallersScope(t *testing.T) {
	scope, ok := estatescope.New([]string{"111"})
	require.True(t, ok)
	lister := &checkLister{checks: []string{"sg-open-ssh"}}
	rec := &recordingPrecedents{set: codefix.PrecedentSet{Known: true, ScopeLimited: true}}
	h := NewHandler(inAccount{}, lister, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithPrecedents(rec)
	text := assetContext(t, estatescope.With(adminCtx(), scope), h)
	assert.True(t, rec.scope, "the lookup sees the caller's account limit and filters by it")
	assert.Equal(t, []string{"111"}, lister.got.ResourceAccountIn, "findings are read in the caller's accounts only")
	assert.Contains(t, text, `"scope_limited":true`)
}
