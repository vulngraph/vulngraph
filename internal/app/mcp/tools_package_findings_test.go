package mcp

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type fakePackageFindings struct {
	rollup    finding.PackageRollup
	err       error
	accountIn []string
	calls     int
}

func (f *fakePackageFindings) OnPackagesOf(_ context.Context, id string, accountIn []string, _ int) (finding.PackageRollup, error) {
	f.calls++
	f.accountIn = accountIn
	r := f.rollup
	r.AssetID = id
	return r, f.err
}

func packageFindingsHandler(assets AssetReader, p *fakePackageFindings) *Handler {
	h := NewHandler(assets, &checkLister{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	if p != nil {
		h = h.WithPackageFindings(p)
	}
	return h
}

func kevRollup() finding.PackageRollup {
	return finding.PackageRollup{
		AssetType: "container_image", PackagesRead: 300, InventoryKnown: true, CVEMatchable: true,
		RollupCounts: finding.RollupCounts{Total: 14, KEV: 3, MaxScore: 92, BySeverity: map[finding.Severity]int{finding.SeverityCritical: 2}},
		Top: []finding.Finding{{ID: "f1", Title: "CVE-2026-0001", ResourceID: "pkg:deb/d/openssl@3.0.1", Severity: finding.SeverityCritical,
			Score: 92, KnownExploited: true, Metadata: map[string]string{"version": "3.0.1", "fixed_version": "3.0.9"}}},
	}
}

func TestGetAssetContext_ImageAndVMIncludePackageFindings(t *testing.T) {
	for _, typ := range []string{"container_image", "ec2_instance"} {
		text := assetContext(t, adminCtx(), packageFindingsHandler(typedAsset{typ: typ}, &fakePackageFindings{rollup: kevRollup()}))
		for _, want := range []string{`"package_findings"`, `"known":true`, `"total":14`, `"known_exploited_count":3`, `"max_score":92`,
			`"fixed_version":"3.0.9"`, `"count_at_least":false`} {
			assert.Contains(t, text, want, typ)
		}
	}
}

func TestGetAssetContext_PackageFindingsUnreadIsNotZero(t *testing.T) {
	text := assetContext(t, adminCtx(), packageFindingsHandler(typedAsset{typ: "container_image"}, &fakePackageFindings{err: errors.New("clickhouse down")}))
	assert.Contains(t, text, `"known":false`)
	assert.Contains(t, text, "could not be read")
	assert.NotContains(t, text, `"total"`)
	assert.NotContains(t, text, "clickhouse down")

	text = assetContext(t, adminCtx(), packageFindingsHandler(typedAsset{typ: "container_image"}, nil))
	assert.Contains(t, text, `"known":false`)
	assert.NotContains(t, text, `"total"`)
}

func TestGetAssetContext_NoPackageFindingsForOtherTypes(t *testing.T) {
	p := &fakePackageFindings{rollup: kevRollup()}
	text := assetContext(t, adminCtx(), packageFindingsHandler(typedAsset{typ: "package"}, p))
	assert.NotContains(t, text, `"package_findings"`)
	assert.Zero(t, p.calls)
}

func TestGetAssetContext_PackageFindingsCarryTheCallersAccounts(t *testing.T) {
	scope, _ := estatescope.New([]string{"111122223333"})
	p := &fakePackageFindings{rollup: kevRollup()}
	text := assetContext(t, estatescope.With(adminCtx(), scope), packageFindingsHandler(typedAsset{typ: "container_image", account: "111122223333"}, p))
	assert.Equal(t, []string{"111122223333"}, p.accountIn)
	assert.Contains(t, text, `"known":true`)
}

func TestPackageFindingsDescriptionStatesTheUnknowns(t *testing.T) {
	assert.Contains(t, packageFindingsDescription, "known false means NOT READ")
	assert.Contains(t, packageFindingsDescription, "UNMEASURED, not clean")
}
