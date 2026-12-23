package collect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestAddExposedSecrets(t *testing.T) {
	res := Result{Assets: []asset.Asset{
		{ID: "fn-a", Type: "lambda_function", Provider: asset.ProviderAWS, AccountID: "1", Metadata: map[string]string{"plaintext_secret_env": "DB_PASSWORD,API_TOKEN"}},
		{ID: "fn-b", Type: "lambda_function", Provider: asset.ProviderAWS, AccountID: "1", Metadata: map[string]string{"plaintext_secret_env": "DB_PASSWORD"}},
		{ID: "fn-clean", Type: "lambda_function", Metadata: map[string]string{"plaintext_secret_env": ""}},
		{ID: "fn-unreadable", Type: "lambda_function", Metadata: map[string]string{}},
	}}
	AddExposedSecrets(&res)

	require.Len(t, res.Edges, 3, "one holds_secret edge per variable; clean and unreadable workloads add none")
	require.Len(t, res.Assets, 4+3)
	ids := map[string]bool{}
	for _, a := range res.Assets[4:] {
		assert.Equal(t, "exposed_secret", a.Type)
		assert.Equal(t, "1", a.AccountID)
		assert.NotContains(t, a.Metadata, "value")
		ids[a.ID] = true
	}
	assert.Len(t, ids, 3, "the same variable name on two workloads is two nodes")
	for _, e := range res.Edges {
		assert.Equal(t, "holds_secret", e.EdgeType)
		assert.True(t, ids[e.DstID])
	}

	again := Result{Assets: res.Assets[:4:4]}
	AddExposedSecrets(&again)
	assert.Equal(t, res.Assets, again.Assets, "deterministic ids")
}

func TestAddExposedSecrets_UserData(t *testing.T) {
	res := Result{Assets: []asset.Asset{
		{ID: "i-1", Type: "ec2_instance", Metadata: map[string]string{"userdata_secrets": "private-key:aaaa,github-token:bbbb"}},
		{ID: "i-2", Type: "ec2_instance", Metadata: map[string]string{"userdata_secrets": ""}},
	}}
	AddExposedSecrets(&res)
	require.Len(t, res.Edges, 2)
	for _, a := range res.Assets[2:] {
		assert.Equal(t, "user_data", a.Metadata["location"])
		assert.NotEmpty(t, a.Metadata["rule"])
	}
}

// Every key a credential is read from is one the asset responses drop: a new
// source that is not listed there would serve its credentials on every asset read.
func TestSecretSourcesAreKeptOffTheWire(t *testing.T) {
	for _, src := range secretSources {
		assert.Contains(t, asset.CredentialMetadataKeys, src.key)
	}
}

// Applying the pass twice (a collector, then the disk overlay) must not repeat a node.
func TestAddExposedSecrets_IsIdempotent(t *testing.T) {
	res := &Result{Assets: []asset.Asset{{ID: "vm", Type: "ec2_instance", Metadata: map[string]string{"disk_secrets": "github-token:0123456789abcdef:/home/a/.env"}}}}
	AddExposedSecrets(res)
	AddExposedSecrets(res)
	var nodes, edges int
	for _, a := range res.Assets {
		if a.Type == "exposed_secret" {
			nodes++
			require.Equal(t, "/home/a/.env", a.Metadata["path"])
			require.Equal(t, "github-token", a.Name)
		}
	}
	for _, e := range res.Edges {
		if e.EdgeType == "holds_secret" {
			edges++
		}
	}
	require.Equal(t, 1, nodes)
	require.Equal(t, 1, edges)
}
