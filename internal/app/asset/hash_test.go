package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestContentHash_StableAndSemantic(t *testing.T) {
	a := Asset{
		ID: "i-1", Name: "web-server", Type: "ec2_instance",
		Provider: ProviderAWS, Region: "eu-west-1", AccountID: "123",
		PublicIP: "1.2.3.4",
		Tags:     map[string]string{"env": "prod", "team": "payments"},
		Metadata: map[string]string{"prov_connector_id": "conn-abc"},
	}
	h1 := ContentHash(a)
	h2 := ContentHash(a)
	require.Equal(t, h1, h2, "same input → same hash")
	require.Len(t, h1, 16, "8 bytes → 16 hex chars")

	// Changing a semantic field changes the hash.
	changed := a
	changed.PublicIP = "5.6.7.8"
	require.NotEqual(t, h1, ContentHash(changed), "PublicIP change must change hash")

	// Changing map insertion order does NOT change the hash.
	reordered := a
	reordered.Tags = map[string]string{"team": "payments", "env": "prod"}
	require.Equal(t, h1, ContentHash(reordered), "map key order must not affect hash")
}

func TestConnectorFingerprint_ChangesOnAssetChange(t *testing.T) {
	assets := []Asset{
		{ID: "i-1", Name: "a", Type: "ec2_instance", Provider: ProviderAWS},
		{ID: "i-2", Name: "b", Type: "ec2_instance", Provider: ProviderAWS},
	}
	fp1 := ConnectorFingerprint(assets)
	fp2 := ConnectorFingerprint(assets)
	require.Equal(t, fp1, fp2, "same assets → same fingerprint")

	// Same assets in different order → same fingerprint (sorted).
	reversed := []Asset{assets[1], assets[0]}
	require.Equal(t, fp1, ConnectorFingerprint(reversed), "asset order must not affect fingerprint")

	// Changed asset → different fingerprint.
	modified := []Asset{
		{ID: "i-1", Name: "a-renamed", Type: "ec2_instance", Provider: ProviderAWS},
		assets[1],
	}
	require.NotEqual(t, fp1, ConnectorFingerprint(modified), "renamed asset must change fingerprint")

	// Empty slice → empty string (no short-circuit on empty collector output).
	require.Empty(t, ConnectorFingerprint(nil))
}

// Two assets that differ in any hashed field must not share a hash: an asset
// whose hash did not move is not written, so a collision keeps the old row.
func TestContentHash_DistinguishesAssetsThatOnlyDifferInWhereAValueSits(t *testing.T) {
	base := Asset{ID: "role-1", Type: "iam_role", Provider: ProviderAWS}
	with := func(edit func(*Asset)) Asset {
		a := base
		edit(&a)
		return a
	}
	pairs := map[string][2]Asset{
		"a key moved from metadata to tags": {
			with(func(a *Asset) { a.Metadata = map[string]string{"role": "admin"} }),
			with(func(a *Asset) { a.Tags = map[string]string{"role": "admin"} }),
		},
		"one key moved, another stayed": {
			with(func(a *Asset) {
				a.Tags = map[string]string{"env": "prod"}
				a.Metadata = map[string]string{"role": "admin"}
			}),
			with(func(a *Asset) { a.Tags = map[string]string{"env": "prod", "role": "admin"} }),
		},
		"a value containing a line break against two entries": {
			with(func(a *Asset) { a.Tags = map[string]string{"a": "1\nb=2"} }),
			with(func(a *Asset) { a.Tags = map[string]string{"a": "1", "b": "2"} }),
		},
		"a key containing the old separator": {
			with(func(a *Asset) { a.Tags = map[string]string{"a=b": "c"} }),
			with(func(a *Asset) { a.Tags = map[string]string{"a": "b=c"} }),
		},
		"a line break moved between adjacent fields": {
			with(func(a *Asset) { a.Name, a.Type = "web\niam_role", "" }),
			with(func(a *Asset) { a.Name = "web" }),
		},
		"a value moved between adjacent fields": {
			with(func(a *Asset) { a.PublicIP = "10.0.0.1" }),
			with(func(a *Asset) { a.PrivateIP = "10.0.0.1" }),
		},
	}
	for name, pair := range pairs {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, ContentHash(pair[0]), ContentHash(pair[1]))
		})
	}
	require.Equal(t, ContentHash(base), ContentHash(with(func(a *Asset) { a.Tags = map[string]string{} })),
		"an empty map and a nil one are the same asset")
}
