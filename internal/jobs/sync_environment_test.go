package jobs

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// The sync stamps the operator's declaration for each asset's account, and a
// cleared declaration leaves no stamp behind.
func TestStampProvenance_DeclaredEnvironment(t *testing.T) {
	c := connector.Connector{ID: "c1", Type: connector.TypeAWS, Environment: connector.EnvironmentDeclaration{
		Default:  asset.EnvStaging,
		Accounts: map[string]asset.Environment{"111111111111": asset.EnvProd},
	}}
	assets := []asset.Asset{
		{ID: "a", AccountID: "111111111111"},
		{ID: "b", AccountID: "222222222222"},
		{ID: "c", AccountID: "222222222222", Tags: map[string]string{"env": "dev"}},
	}
	stampProvenance(assets, c)

	require.Equal(t, asset.EnvClassification{Env: asset.EnvProd, Source: asset.EnvSourceConnectorAccount}, asset.ClassifyEnvironment(assets[0]))
	require.Equal(t, asset.EnvClassification{Env: asset.EnvStaging, Source: asset.EnvSourceConnector}, asset.ClassifyEnvironment(assets[1]))
	require.Equal(t, asset.EnvClassification{Env: asset.EnvDev, Source: "tag:env"}, asset.ClassifyEnvironment(assets[2]), "the resource's own tag wins")

	stampProvenance(assets, connector.Connector{ID: "c1", Type: connector.TypeAWS})
	for _, a := range assets {
		require.NotContains(t, a.Metadata, asset.MetaDeclaredEnvironment)
		require.NotContains(t, a.Metadata, asset.MetaDeclaredEnvironmentSource)
	}
	require.Equal(t, asset.EnvUnknown, asset.ClassifyEnvironment(assets[1]).Env)
}
