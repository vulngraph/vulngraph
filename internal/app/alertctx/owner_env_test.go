package alertctx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// fakeOwners resolves through asset.ResolveOwnership with the evidence it
// holds for an asset, or fails with err.
type fakeOwners struct {
	evidence map[string]asset.OwnershipEvidence
	err      error
}

func (f fakeOwners) ResolveOwner(_ context.Context, a asset.Asset, keys []string) (asset.Ownership, error) {
	if f.err != nil {
		return asset.Ownership{}, f.err
	}
	return asset.ResolveOwnership(a, f.evidence[a.ID], keys), nil
}

func contextFor(t *testing.T, svc *Service, id string) AssetSummary {
	t.Helper()
	res, err := svc.Context(context.Background(), []string{id})
	require.NoError(t, err)
	require.Len(t, res.Assets, 1)
	return res.Assets[0].Asset
}

func TestContext_EnvironmentIsClassified(t *testing.T) {
	cases := map[string]struct {
		tags        map[string]string
		account     string
		env, source string
	}{
		"tag value folded to its stage": {tags: map[string]string{"Environment": "Production"}, env: "prod", source: "tag:Environment"},
		"namespaced key":                {tags: map[string]string{"app.kubernetes.io/environment": "stg"}, env: "staging", source: "tag:app.kubernetes.io/environment"},
		"from a named project id":       {account: "acme-dev-1", env: "dev", source: "account_id"},
		"untagged is unknown, never ''": {env: "unknown", source: ""},
		"conflicting tags are unknown":  {tags: map[string]string{"env": "prod", "stage": "dev"}, env: "unknown", source: "conflict:tag"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			a := asset.Asset{ID: "i-0123456789abcdef0", Name: "web-1", Type: "ec2_instance", AccountID: c.account, Tags: c.tags}
			got := contextFor(t, newSvc(&fakeStore{assets: []asset.Asset{a}}, fakeBlast{}, fakeFindings{}), a.ID)
			assert.Equal(t, c.env, got.Environment)
			assert.Equal(t, c.source, got.EnvironmentSource)
		})
	}
}

func TestContext_OwnerComesFromTheResolver(t *testing.T) {
	untagged := asset.Asset{ID: "i-0123456789abcdef0", Name: "web-1", Type: "ec2_instance"}
	store := &fakeStore{assets: []asset.Asset{untagged}}
	iac := fakeOwners{evidence: map[string]asset.OwnershipEvidence{untagged.ID: {
		DefinedIn: []asset.Edge{{SrcID: untagged.ID, DstID: "github:acme/infra", Properties: map[string]string{"confidence": "high", "path": "web/main.tf"}}},
		Repos:     map[string]asset.Asset{"github:acme/infra": {ID: "github:acme/infra", Metadata: map[string]string{asset.MetaCodeowners: "/web/ @acme/web-team\n"}}},
	}}}

	got := contextFor(t, newSvc(store, fakeBlast{}, fakeFindings{}).WithOwners(iac, nil), untagged.ID)
	assert.Equal(t, "web-team", got.Owner, "an owner no tag names still reaches the alert, as on the asset page")
	assert.Equal(t, "codeowners", got.OwnerSource)

	got = contextFor(t, newSvc(store, fakeBlast{}, fakeFindings{}).WithOwners(fakeOwners{}, nil), untagged.ID)
	assert.Empty(t, got.Owner)
	assert.Equal(t, "none", got.OwnerSource, "resolved, and nobody owns it")

	got = contextFor(t, newSvc(store, fakeBlast{}, fakeFindings{}).WithOwners(fakeOwners{err: errors.New("ch down")}, nil), untagged.ID)
	assert.Empty(t, got.Owner)
	assert.Equal(t, OwnerUnknown, got.OwnerSource, "a failed lookup is unknown, never unowned")

	got = contextFor(t, newSvc(store, fakeBlast{}, fakeFindings{}), untagged.ID)
	assert.Equal(t, OwnerUnknown, got.OwnerSource, "no resolver wired is unknown, never unowned")
}

func TestSummary_SaysWhenEnvironmentOrOwnerIsUnknown(t *testing.T) {
	untagged := asset.Asset{ID: "i-0123456789abcdef0", Name: "web-1", Type: "ec2_instance"}
	store := &fakeStore{assets: []asset.Asset{untagged}}
	summary := func(svc *Service) string {
		res, err := svc.Context(context.Background(), []string{untagged.ID})
		require.NoError(t, err)
		require.Len(t, res.Assets, 1)
		return res.Assets[0].Summary
	}

	s := summary(newSvc(store, fakeBlast{}, fakeFindings{}).WithOwners(fakeOwners{err: errors.New("ch down")}, nil))
	assert.Contains(t, s, "env unknown")
	assert.Contains(t, s, "owner unknown")

	s = summary(newSvc(store, fakeBlast{}, fakeFindings{}).WithOwners(fakeOwners{}, nil))
	assert.Contains(t, s, "unowned")
	assert.NotContains(t, s, "owner unknown")
}

func TestContext_OwnerHonoursTheConfiguredTagKeys(t *testing.T) {
	a := asset.Asset{ID: "i-0123456789abcdef0", Name: "web-1", Type: "ec2_instance", Tags: map[string]string{"cost-center": "Billing", "team": "payments"}}
	svc := newSvc(&fakeStore{assets: []asset.Asset{a}}, fakeBlast{}, fakeFindings{}).
		WithOwners(fakeOwners{}, asset.OwnerTagKeys([]string{"cost-center"}))
	got := contextFor(t, svc, a.ID)
	assert.Equal(t, "billing", got.Owner)
	assert.Equal(t, "tag", got.OwnerSource)
}
