package mcp

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type typedAsset struct {
	fakeAssets
	typ, account string
}

func (a typedAsset) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	return asset.Asset{ID: id, Name: id, Type: a.typ, AccountID: a.account}, nil
}

type fakeLocations struct {
	loc    asset.Locations
	err    error
	filter asset.LocationsFilter
}

func (f *fakeLocations) Locations(_ context.Context, id string, flt asset.LocationsFilter) (asset.Locations, error) {
	f.filter = flt
	f.loc.AssetID = id
	return f.loc, f.err
}

func locationsHandler(assets AssetReader, l LocationsReader) *Handler {
	h := NewHandler(assets, &checkLister{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	if l != nil {
		h = h.WithLocations(l)
	}
	return h
}

func TestGetAssetContext_PackageIncludesLocations(t *testing.T) {
	loc := &fakeLocations{loc: asset.Locations{Images: []asset.InstalledImage{{
		ID: "image/sha256:aaa", Repository: "registry.example/app", Tag: "1.0", Digest: "sha256:aaa", AccountID: "111122223333",
		RunningCount: 1, RunningKnown: true, Running: []asset.RunningWorkload{{ID: "pod/1", Type: "k8s_pod", Name: "app-1"}},
		Owners: []asset.ImageOwner{{ID: "repo/1", Name: "example/app", Provenance: "image_ref", Confidence: "medium"}},
	}, {ID: "image/sha256:bbb", Repository: "registry.example/other", RunningKnown: true}}}}
	text := assetContext(t, adminCtx(), locationsHandler(typedAsset{typ: "package"}, loc))
	for _, want := range []string{`"locations"`, `"known":true`, `"image_count":2`, `"running_image_count":1`,
		`"repository":"registry.example/app"`, `"owner_known":true`, `"owner_known":false`, `"provenance":"image_ref"`, `"running_count":1`} {
		assert.Contains(t, text, want)
	}
}

func TestGetAssetContext_LocationsUnreadIsNotEmpty(t *testing.T) {
	text := assetContext(t, adminCtx(), locationsHandler(typedAsset{typ: "package"}, &fakeLocations{err: errors.New("clickhouse down")}))
	assert.Contains(t, text, `"known":false`)
	assert.Contains(t, text, "could not be read")
	assert.NotContains(t, text, `"images"`)
	assert.NotContains(t, text, "clickhouse down")

	text = assetContext(t, adminCtx(), locationsHandler(typedAsset{typ: "package"}, nil))
	assert.Contains(t, text, `"known":false`)
}

func TestGetAssetContext_NoLocationsForOtherTypes(t *testing.T) {
	text := assetContext(t, adminCtx(), locationsHandler(typedAsset{typ: "ec2_instance"}, &fakeLocations{}))
	assert.NotContains(t, text, `"locations"`)
}

func TestGetAssetContext_LocationsCarryTheCallersAccounts(t *testing.T) {
	scope, _ := estatescope.New([]string{"111122223333"})
	loc := &fakeLocations{}
	text := assetContext(t, estatescope.With(adminCtx(), scope), locationsHandler(typedAsset{typ: "container_image", account: "111122223333"}, loc))
	assert.Equal(t, []string{"111122223333"}, loc.filter.AccountIn)
	assert.Contains(t, text, `"known":true`)
}
