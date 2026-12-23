package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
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
		WithPackageFindings(rollupFindings{}).WithLocations(oneImageLocations{got: got})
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
	require.EqualValues(t, 96, reachable[0].(map[string]any)["risk_score"], "highest risk first")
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

func TestBoundReachable(t *testing.T) {
	many := make([]asset.Asset, maxContextReachable+5)
	for i := range many {
		many[i] = asset.Asset{ID: fmt.Sprintf("a%02d", i), RiskScore: uint8(i % 3)}
	}
	for name, tc := range map[string]struct {
		in            []asset.Asset
		wantIDs       []string
		wantLen       int
		wantTruncated bool
	}{
		"none":                     {in: nil, wantLen: 0},
		"fewer than the bound":     {in: []asset.Asset{{ID: "low", RiskScore: 1}, {ID: "high", RiskScore: 9}}, wantIDs: []string{"high", "low"}, wantLen: 2},
		"ties keep the walk order": {in: []asset.Asset{{ID: "x", RiskScore: 5}, {ID: "y", RiskScore: 5}}, wantIDs: []string{"x", "y"}, wantLen: 2},
		"more than the bound":      {in: many, wantLen: maxContextReachable, wantTruncated: true},
		"exactly the bound":        {in: many[:maxContextReachable], wantLen: maxContextReachable},
	} {
		t.Run(name, func(t *testing.T) {
			got, truncated := boundReachable(tc.in)
			require.Len(t, got, tc.wantLen)
			require.Equal(t, tc.wantTruncated, truncated)
			for i, id := range tc.wantIDs {
				require.Equal(t, id, got[i].ID)
			}
			for i := 1; i < len(got); i++ {
				require.GreaterOrEqual(t, got[i-1].RiskScore, got[i].RiskScore, "highest risk first")
			}
		})
	}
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
			require.Contains(t, a, "risk_score")
			require.Contains(t, a, "environment")
		})
	}
}
