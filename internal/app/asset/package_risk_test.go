package asset

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubPackageRisk struct {
	risk AssetRisk
	err  error
}

func (s stubPackageRisk) PackageRisk(context.Context, Asset) (AssetRisk, error) { return s.risk, s.err }

// An image's findings sit on the packages it ships, so its own rollup is not
// its risk: a builder image with 957 package findings, 3 of them KEV, read
// finding_count 0, max_score 0, risk_known true. The single-asset read rolls
// the package findings in; without them the image's risk is unmeasured, never
// a known 0. Any other asset is served its own rollup.
func TestGet_ImageRiskIncludesItsPackages(t *testing.T) {
	fr := newFakeRepo()
	fr.assets["img"] = Asset{ID: "img", Type: "container_image"}
	fr.assets["i-1"] = Asset{ID: "i-1", Type: "ec2_instance"}
	own := stubRisk{byID: map[string]AssetRisk{"img": {Count: 1, MaxScore: 20, Band: "low"}}}
	pkgs := stubPackageRisk{risk: AssetRisk{Count: 957, MaxScore: 97, Band: "critical", IncludesPackages: true}}

	get := func(h *Handler, id string) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/assets/"+id, nil)
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h.Get(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		return got
	}

	got := get(NewHandler(NewService(fr), own).WithPackageRisk(pkgs), "img")
	assert.Equal(t, true, got["risk_known"])
	assert.Equal(t, true, got["risk_includes_packages"])
	assert.EqualValues(t, 958, got["finding_count"], "the image's own finding plus its packages'")
	assert.EqualValues(t, 97, got["max_score"])
	assert.Equal(t, "critical", got["risk_band"])
	// The image's own findings, the count its Assets list row shows, are on
	// the page too, so the two never disagree about the image.
	assert.EqualValues(t, 1, got["own_finding_count"])
	row := rowResponse(ListedAsset{Asset: fr.assets["img"], RiskKnown: true, Risk: own.byID["img"]}, nil)
	require.NotNil(t, row.OwnFindingCount)
	assert.EqualValues(t, got["own_finding_count"], *row.OwnFindingCount)

	for name, h := range map[string]*Handler{
		"no package reader":   NewHandler(NewService(fr), own),
		"package read failed": NewHandler(NewService(fr), own).WithPackageRisk(stubPackageRisk{err: errors.New("ch down")}),
	} {
		got := get(h, "img")
		assert.Equal(t, false, got["risk_known"], name)
		assert.Equal(t, PackageRiskReason, got["risk_unknown_reason"], name)
		assert.NotContains(t, got, "risk_includes_packages", name)
	}

	vm := get(NewHandler(NewService(fr), own).WithPackageRisk(pkgs), "i-1")
	assert.Equal(t, true, vm["risk_known"], "a VM's advisories are its own findings")
	assert.NotContains(t, vm, "risk_unknown_reason")
	assert.EqualValues(t, 0, vm["finding_count"])
}

// A list row reads no package rollup, so an image's row is unmeasured with the
// reason, never ranked as clean; a ranking says it cannot place images.
func TestList_ImageRiskIsUnmeasuredOnARow(t *testing.T) {
	row := rowResponse(ListedAsset{Asset: Asset{ID: "img", Type: "container_image"}, RiskKnown: true}, nil)
	assert.False(t, row.RiskKnown)
	assert.Equal(t, PackageRiskReason, row.RiskUnknownReason)
	other := rowResponse(ListedAsset{Asset: Asset{ID: "pkg", Type: "package"}, RiskKnown: true}, nil)
	assert.True(t, other.RiskKnown)
	assert.Empty(t, other.RiskUnknownReason)

	ranked := NewListResponse(Page{Items: []ListedAsset{}}, ListRequest{Rank: RankByRisk})
	assert.Equal(t, PackageRiskTypes, ranked.RankUnrankedTypes)
	plain := NewListResponse(Page{Items: []ListedAsset{}}, ListRequest{})
	assert.Empty(t, plain.RankUnrankedTypes)

	// Only a list that can hold images says it cannot rank them.
	for kind, want := range map[Kind][]string{KindSoftware: PackageRiskTypes, KindCode: nil, KindIdentity: nil, KindResource: nil} {
		got := NewListResponse(Page{}, ListRequest{Filter: Filter{Kind: kind}, Rank: RankByRisk})
		assert.Equal(t, want, got.RankUnrankedTypes, kind)
	}
	pkgOnly := NewListResponse(Page{}, ListRequest{Filter: Filter{Kind: KindSoftware, Type: "package"}, Rank: RankByRisk})
	assert.Empty(t, pkgOnly.RankUnrankedTypes)
}

// The fold keeps the worse of the image's own worst finding and its packages'.
func TestFoldPackageRisk(t *testing.T) {
	img := Asset{ID: "img", Type: "container_image"}
	pkgs := stubPackageRisk{risk: AssetRisk{Count: 2, MaxScore: 40, Band: "medium", IncludesPackages: true}}
	got := FoldPackageRisk(t.Context(), pkgs, img, AssetRisk{Count: 1, MaxScore: 70, Band: "high"}, true)
	assert.Equal(t, AssetRisk{Count: 3, MaxScore: 70, Band: "high", IncludesPackages: true}, got)
	got = FoldPackageRisk(t.Context(), pkgs, img, AssetRisk{}, true)
	assert.Equal(t, AssetRisk{Count: 2, MaxScore: 40, Band: "medium", IncludesPackages: true}, got)
	got = FoldPackageRisk(t.Context(), pkgs, img, AssetRisk{}, false)
	assert.False(t, got.IncludesPackages, "an unread own rollup stays unread")
}
