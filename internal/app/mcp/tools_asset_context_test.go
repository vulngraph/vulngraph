package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// imageAssets serves a container image that runs n packages, each reachable
// from it, sized like a real image's inventory.
type imageAssets struct {
	fakeAssets
	packages int
}

func (i imageAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	return asset.Asset{
		ID: id, Name: "registry.example/payments/api:2026.12.1", Type: "container_image", Provider: asset.ProviderAWS,
		Region: "eu-west-1", AccountID: "111122223333", RiskScore: 71,
		Tags:     map[string]string{"Name": "payments-api", "Team": "payments"},
		Metadata: map[string]string{"image_ref": "registry.example/payments/api:2026.12.1", "image_id": "sha256:" + strings.Repeat("a", 64)},
		LastSeen: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
	}, nil
}

func (i imageAssets) BlastRadius(_ context.Context, id string, _ int) (asset.BlastRadius, error) {
	br := asset.BlastRadius{SeedID: id, Assets: []asset.Asset{{ID: id, Type: "container_image"}}}
	for n := range i.packages {
		purl := fmt.Sprintf("pkg:deb/debian/libexample-%d@1.2.%d-4+deb12u1?arch=amd64&distro=debian-12", n, n)
		br.Assets = append(br.Assets, asset.Asset{
			ID: purl, Name: fmt.Sprintf("libexample-%d", n), Type: "package", Provider: asset.ProviderAWS, Region: "global",
			RiskScore: uint8(n % 97),
			Metadata:  map[string]string{"purl": purl, "ecosystem": "deb", "version": fmt.Sprintf("1.2.%d-4+deb12u1", n), "license": "GPL-2.0-or-later"},
		})
	}
	return br, nil
}

type rollupFindings struct{}

func (rollupFindings) OnPackagesOf(_ context.Context, id string, _ []string, top int) (finding.PackageRollup, error) {
	r := finding.PackageRollup{AssetID: id, AssetType: "container_image", PackagesRead: 2000, PackagesTruncated: true, InventoryKnown: true, CVEMatchable: true}
	r.Total, r.KEV, r.MaxScore = 3400, 12, 96
	r.BySeverity = map[finding.Severity]int{finding.SeverityCritical: 40, finding.SeverityHigh: 900}
	for n := range top {
		r.Top = append(r.Top, finding.Finding{ID: fmt.Sprintf("f-%d", n), CheckID: fmt.Sprintf("CVE-2026-%05d", n), Severity: finding.SeverityCritical, Score: 96})
	}
	return r, nil
}

type oneImageLocations struct{ got *asset.LocationsFilter }

func (l oneImageLocations) Locations(_ context.Context, id string, f asset.LocationsFilter) (asset.Locations, error) {
	*l.got = f
	return asset.Locations{AssetID: id, Images: []asset.InstalledImage{{ID: id, Repository: "registry.example/payments/api", Tag: "2026.12.1",
		Digest: "sha256:" + strings.Repeat("a", 64), AccountID: "111122223333", Region: "eu-west-1", InRegistry: true, RunningKnown: true}}}, nil
}

func imageContextHandler(packages int, got *asset.LocationsFilter) *Handler {
	return NewHandler(imageAssets{packages: packages}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithPackageFindings(rollupFindings{}).WithLocations(oneImageLocations{got: got}).
		WithAssetDetail(nil, packageRisk{})
}

// packageRisk gives package n of imageAssets a worst finding score of
// (n*7)%97, unrelated to its stored base score n%97.
type packageRisk struct{}

func (packageRisk) RiskByResource(_ context.Context, ids []string) (map[string]asset.AssetRisk, error) {
	out := map[string]asset.AssetRisk{}
	for _, id := range ids {
		var n int
		if _, err := fmt.Sscanf(id, "pkg:deb/debian/libexample-%d@", &n); err == nil {
			out[id] = asset.AssetRisk{Count: 1, MaxScore: uint8((n * 7) % 97)}
		}
	}
	return out, nil
}

// A container image reaches every package it runs. Its context still fits
// under the cap whole: the reachable list is bounded, highest risk first, with
// the full count and a truncated flag beside it.
func TestGetAssetContext_ContainerImageFitsTheCap(t *testing.T) {
	var got asset.LocationsFilter
	h := imageContextHandler(1500, &got)
	resp := callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "img-1"})
	require.Nil(t, resp.Error)
	require.Len(t, resp.Result.(map[string]any)["content"].([]any), 1, "no truncation notice")
	out := fencedBody(t, resp)
	require.NotContains(t, out, truncatedKey)

	require.EqualValues(t, 1500, out["blast_radius"], "the count covers every reachable asset")
	require.Equal(t, true, out["reachable_truncated"])
	reachable := out["reachable"].([]any)
	require.Len(t, reachable, maxContextReachable)
	require.Equal(t, true, out["reachable_risk_known"])
	require.EqualValues(t, 96, reachable[0].(map[string]any)["max_score"], "worst finding first")
	require.NotContains(t, reachable[0], "risk_score", "the stored base score is not served as a risk")
	for i := 1; i < len(reachable); i++ {
		require.GreaterOrEqual(t, reachable[i-1].(map[string]any)["max_score"], reachable[i].(map[string]any)["max_score"])
	}
	require.Equal(t, maxContextLocationImages, got.Limit, "the locations read is bounded")
	pf := out["package_findings"].(map[string]any)
	require.Equal(t, true, pf["known"])

	// The fixture is sized like a real image: the unbounded list overflows the cap.
	br, err := imageAssets{packages: 1500}.BlastRadius(context.Background(), "img-1", 2)
	require.NoError(t, err)
	full, err := json.Marshal(br.Assets)
	require.NoError(t, err)
	require.Greater(t, len(full), maxResultBytes)
}

var snakeKey = regexp.MustCompile(`^[a-z0-9_]+$`)

// requireSnakeCaseKeys walks a decoded JSON value and fails on any object key
// that is not snake_case. tags and metadata hold the operator's own keys.
func requireSnakeCaseKeys(t *testing.T, v any, path string) {
	t.Helper()
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			require.Truef(t, snakeKey.MatchString(k), "key %q at %s is not snake_case", k, path)
			if k == "tags" || k == "metadata" {
				continue
			}
			requireSnakeCaseKeys(t, child, path+"."+k)
		}
	case []any:
		for i, child := range v {
			requireSnakeCaseKeys(t, child, fmt.Sprintf("%s[%d]", path, i))
		}
	}
}

// get_asset_context is shaped by snake_case response structs, never by the
// domain structs' Go field names.
func TestGetAssetContext_KeysAreSnakeCase(t *testing.T) {
	var got asset.LocationsFilter
	for name, h := range map[string]*Handler{
		"container image": imageContextHandler(30, &got),
		"instance":        newHandler(),
	} {
		t.Run(name, func(t *testing.T) {
			out := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "i-1"}))
			requireSnakeCaseKeys(t, out, "$")
			a := out["asset"].(map[string]any)
			require.Equal(t, "i-1", a["id"])
			require.Contains(t, a, "graph_base_score")
			require.NotContains(t, a, "risk_score", "the severity floor must not read as the asset's risk")
			require.Contains(t, a, "risk_known")
			require.Contains(t, a, "environment")
		})
	}
}

type fakeAssetDetail struct {
	ownerErr, tierErr error
	why               asset.ExposureUnknown
}

func (f fakeAssetDetail) ResolveOwner(context.Context, asset.Asset, []string) (asset.Ownership, error) {
	return asset.Ownership{Team: "payments", Source: asset.OwnerSourceCodeowners, Confidence: "high"}, f.ownerErr
}

func (f fakeAssetDetail) ExposureAssess(context.Context, asset.Asset) (string, asset.ExposureUnknown, error) {
	if f.tierErr != nil {
		return "unknown", asset.ExposureUnknownReadFailed, f.tierErr
	}
	if f.why != "" {
		return asset.ExposureTierUnknown, f.why, nil
	}
	return asset.PublicAccessPossible, "", nil
}

// An unknown exposure tier says why: a row rewritten since the last sweep is
// not a failed read.
func TestGetAssetContext_UnknownExposureSaysWhy(t *testing.T) {
	for _, why := range []asset.ExposureUnknown{asset.ExposureUnknownRewritten, asset.ExposureUnknownNoSweep, asset.ExposureUnknownNotEvaluated} {
		h := newHandler().WithAssetDetail(fakeAssetDetail{why: why}, fakeAssetRisk{})
		a := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "i-1"}))["asset"].(map[string]any)
		require.Equal(t, "unknown", a["exposure_tier"])
		require.Equal(t, string(why), a["exposure_unknown_reason"])
	}
	h := newHandler().WithAssetDetail(fakeAssetDetail{}, fakeAssetRisk{})
	a := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "i-1"}))["asset"].(map[string]any)
	require.NotContains(t, a, "exposure_unknown_reason", "a graded tier carries no reason")
}

type fakeAssetRisk struct{ err error }

func (f fakeAssetRisk) RiskByResource(_ context.Context, ids []string) (map[string]asset.AssetRisk, error) {
	if f.err != nil {
		return nil, f.err
	}
	return map[string]asset.AssetRisk{ids[0]: {Count: 7, MaxScore: 91, Band: "page"}}, nil
}

// An account-limited credential gets no owner: resolving it reads
// repositories, which belong to no account.
func TestGetAssetContext_ScopedCallerGetsNoOwner(t *testing.T) {
	h := NewHandler(scopedAssets{got: &asset.Filter{}}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithAssetDetail(fakeAssetDetail{}, fakeAssetRisk{})
	ctx := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	a := fencedBody(t, callTool(t, ctx, h, "get_asset_context", map[string]any{"asset_id": "in-111"}))["asset"].(map[string]any)
	require.NotContains(t, a, "owner")
	require.Equal(t, true, a["risk_known"])
}

// The asset block is GET /api/assets/{id}: owner, exposure tier and finding
// risk beside the row, each reading as unmeasured when its read failed.
func TestGetAssetContext_AssetBlockIsTheRESTDetail(t *testing.T) {
	call := func(ctx context.Context, d AssetDetailSource, r AssetRiskReader) map[string]any {
		t.Helper()
		h := newHandler()
		if d != nil || r != nil {
			h.WithAssetDetail(d, r)
		}
		return fencedBody(t, callTool(t, ctx, h, "get_asset_context", map[string]any{"asset_id": "i-1"}))["asset"].(map[string]any)
	}
	for name, tc := range map[string]struct {
		ctx       context.Context
		detail    AssetDetailSource
		risk      AssetRiskReader
		wantOwner bool
		wantTier  string
		wantRisk  bool
	}{
		"every read succeeds": {ctx: viewerCtx(), detail: fakeAssetDetail{}, risk: fakeAssetRisk{}, wantOwner: true, wantTier: "possible", wantRisk: true},
		"reads failed":        {ctx: viewerCtx(), detail: fakeAssetDetail{ownerErr: errors.New("x"), tierErr: errors.New("x")}, risk: fakeAssetRisk{err: errors.New("x")}, wantTier: "unknown"},
		"not wired":           {ctx: viewerCtx()},
	} {
		t.Run(name, func(t *testing.T) {
			a := call(tc.ctx, tc.detail, tc.risk)
			require.Equal(t, tc.wantOwner, a["owner"] != nil)
			if tc.wantTier == "" {
				require.NotContains(t, a, "exposure_tier", "not read is absent, never none")
			} else {
				require.Equal(t, tc.wantTier, a["exposure_tier"])
			}
			require.Equal(t, tc.wantRisk, a["risk_known"])
			if tc.wantRisk {
				require.EqualValues(t, 7, a["finding_count"])
				require.Equal(t, "page", a["risk_band"])
			}
		})
	}
}

// roleAssets serves one AWS role carrying the given metadata.
type roleAssets struct {
	fakeAssets
	meta map[string]string
}

func (r roleAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	return asset.Asset{ID: id, Name: id, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "111", Metadata: r.meta}, nil
}

// The asset block states an AWS role's admin signal as the REST detail does:
// admin_known always, is_admin only when it is known.
func TestGetAssetContext_AdminSignal(t *testing.T) {
	for name, tc := range map[string]struct {
		meta  map[string]string
		known bool
		admin any // nil: absent
	}{
		"admin":     {map[string]string{asset.MetaAdminKnown: "true", asset.MetaIsAdmin: "true"}, true, true},
		"not admin": {map[string]string{asset.MetaAdminKnown: "true", asset.MetaIsAdmin: "false"}, true, false},
		"unknown":   {map[string]string{asset.MetaAdminKnown: "false", asset.MetaIsAdmin: "true"}, false, nil},
		"grant":     {map[string]string{asset.MetaAdminKnown: "false", asset.MetaAdminGrant: "true"}, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			h := NewHandler(roleAssets{meta: tc.meta}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
				WithLimits(unlimited{}, unlimited{})
			a := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "arn:aws:iam::111:role/r"}))["asset"].(map[string]any)
			require.Equal(t, tc.known, a["admin_known"])
			if tc.meta[asset.MetaAdminGrant] == "true" {
				require.Equal(t, true, a["admin_grant"], "an unconfirmed admin reads as the identity summary counts it")
			}
			if tc.admin == nil {
				require.NotContains(t, a, "is_admin", "an unknown admin signal is never stated as not admin")
			} else {
				require.Equal(t, tc.admin, a["is_admin"])
			}
		})
	}
}

type fakeInternetReach struct{ reach asset.GraphReach }

func (f fakeInternetReach) InternetReach(context.Context, string) (asset.GraphReach, error) {
	return f.reach, nil
}

// An agent reading exposure_tier none alone took an EKS node the graph could
// not measure as clean. The asset block carries internet_reach beside it, with
// the same summary sentence the asset page shows (asset.ReadInternetReach).
func TestGetAssetContext_InternetReachBesideExposure(t *testing.T) {
	const why = "a reachable load balancer may forward to it through a target group whose targets were not read or did not resolve to an inventoried instance"
	reach := fakeInternetReach{reach: asset.GraphReach{Hops: asset.GraphReachUnknown, Reason: why}}
	h := newHandler().WithAssetDetail(fakeAssetDetail{}, fakeAssetRisk{}).WithAssetInternetReach(reach)
	a := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "i-1"}))["asset"].(map[string]any)
	got, ok := a["internet_reach"].(map[string]any)
	require.True(t, ok, "internet_reach is served beside exposure_tier")
	want := asset.ReadInternetReach(context.Background(), reach, "i-1")
	require.Equal(t, asset.ReachStateNotMeasured, got["state"])
	require.Equal(t, why, got["reason"])
	require.Equal(t, want.Summary, got["summary"], "the same wording as GET /api/assets/{id}")

	plain := fencedBody(t, callTool(t, viewerCtx(), newHandler(), "get_asset_context", map[string]any{"asset_id": "i-1"}))["asset"].(map[string]any)
	noEngine := plain["internet_reach"].(map[string]any)
	require.Equal(t, asset.ReachStateNotMeasured, noEngine["state"], "no graph engine: unknown, as GET /api/assets/{id} says")
	require.Equal(t, asset.ReadInternetReach(context.Background(), nil, "i-1").Summary, noEngine["summary"])
}
