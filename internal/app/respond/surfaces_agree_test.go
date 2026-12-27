package respond

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// oneAsset serves a single asset to alertctx: its index, hydration, exposure,
// blast walk and findings. Only the asset block matters here.
type oneAsset struct{ a asset.Asset }

func (o oneAsset) LiveIDs(_ context.Context, ids []string) ([]string, error) {
	for _, id := range ids {
		if id == o.a.ID {
			return []string{id}, nil
		}
	}
	return nil, nil
}

func (oneAsset) IDsByAttribute(context.Context, []string, []string) ([]string, bool, error) {
	return nil, false, nil
}

func (o oneAsset) ByIDs(context.Context, []string) ([]asset.Asset, error) {
	return []asset.Asset{o.a}, nil
}

func (oneAsset) ExposureTier(context.Context, asset.Asset) (string, error) {
	return asset.PublicAccessNone, nil
}

func (oneAsset) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	return asset.BlastRadius{}, errors.New("not walked here")
}

func (oneAsset) List(context.Context, finding.Filter) ([]finding.Finding, error) { return nil, nil }

// tagOwners is the asset API's resolver on an asset with no graph evidence.
type tagOwners struct{}

func (tagOwners) ResolveOwner(_ context.Context, a asset.Asset, keys []string) (asset.Ownership, error) {
	return asset.ResolveOwnership(a, asset.OwnershipEvidence{}, keys), nil
}

// TestEnvironmentAndTagOwnerAgreeAcrossSurfaces: an alert's context, the
// decide context pack and GET /api/assets/{id} name the same environment,
// with the same evidence, for the same asset. Owner agreement is checked
// only for owners that come from tags: the pack carries the raw owner tag,
// not the resolver's CODEOWNERS or IaC owner, so for an untagged asset the
// alert and the asset page can name an owner the pack does not.
func TestEnvironmentAndTagOwnerAgreeAcrossSurfaces(t *testing.T) {
	keys := asset.OwnerTagKeys([]string{"cost-center"})
	cases := map[string]asset.Asset{
		"tagged prod, mixed case":  {Tags: map[string]string{"Environment": "Production", "Owner": "Payments"}},
		"namespaced key":           {Tags: map[string]string{"app.kubernetes.io/environment": "stg", "team": "web"}},
		"metadata only":            {Metadata: map[string]string{"stage": "dev"}, Tags: map[string]string{"cost-center": "Billing"}},
		"from a named project id":  {AccountID: "acme-prod-1"},
		"conflicting tags":         {Tags: map[string]string{"env": "prod", "stage": "dev"}},
		"untagged":                 {},
		"non-prod names no stage":  {Tags: map[string]string{"env": "non-prod"}},
		"kubernetes namespace tag": {Tags: map[string]string{"namespace": "payments-staging"}},
	}
	for name, a := range cases {
		t.Run(name, func(t *testing.T) {
			a.ID, a.Name, a.Type = "i-0123456789abcdef0", "web-1", "ec2_instance"

			owner := asset.ResolveOwnership(a, asset.OwnershipEvidence{}, keys)
			api := asset.NewDetailResponse(a, asset.AssetRisk{}, false, &owner, "", "")
			require.NotEmpty(t, api.Environment, "the asset API never serves an empty environment")

			svc := alertctx.NewService(oneAsset{a}, oneAsset{a}, oneAsset{a}, oneAsset{a}).WithOwners(tagOwners{}, keys)
			res, err := svc.Context(context.Background(), []string{a.ID})
			require.NoError(t, err)
			wire := alertctx.ToResponse(res)
			require.Len(t, wire.Assets, 1)
			alert := wire.Assets[0].Asset

			pack := packSvc().WithOwnerTagKeys(keys).provenanceOf(a)

			require.Equal(t, string(api.Environment), alert.Environment, "alert context and asset API")
			require.Equal(t, api.EnvironmentSource, alert.EnvironmentSource, "alert context and asset API")
			require.Equal(t, string(api.Environment), pack.Environment, "decide pack and asset API")
			require.Equal(t, api.EnvironmentSource, pack.Env.Source, "decide pack and asset API")

			require.NotNil(t, api.Owner)
			require.Equal(t, api.Owner.Team, alert.Owner, "alert context and asset API")
			require.Equal(t, string(api.Owner.Source), alert.OwnerSource, "alert context and asset API")
			// The pack keeps the raw tag label for the reasoner and its
			// fingerprint; it names the same team once normalised.
			require.Equal(t, api.Owner.Team, asset.NormalizeOwner(pack.Owner), "decide pack and asset API")
		})
	}
}
