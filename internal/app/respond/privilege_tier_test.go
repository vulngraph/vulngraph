package respond

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestPrivilegeTierOf(t *testing.T) {
	cases := []struct {
		name         string
		seed         asset.Asset
		resourceType string
		want         string
	}{
		{"graded role", asset.Asset{Type: "iam_role", Metadata: map[string]string{"privilege_tier": "standard"}}, "iam_role", "standard"},
		{"admin user", asset.Asset{Type: "iam_user", Metadata: map[string]string{"privilege_tier": "admin"}}, "", "admin"},
		{"ungraded role", asset.Asset{Type: "iam_role"}, "iam_role", PrivilegeUnknown},
		{"stamped unknown", asset.Asset{Type: "gcp_service_account", Metadata: map[string]string{"privilege_tier": "unknown"}}, "", PrivilegeUnknown},
		// A name-keyed finding whose seed did not resolve is still an identity.
		{"no seed", asset.Asset{}, "iam_role", PrivilegeUnknown},
		{"not an identity", asset.Asset{Type: "ec2_instance"}, "ec2_instance", ""},
		{"no resource", asset.Asset{}, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, privilegeTierOf(c.seed, c.resourceType))
		})
	}
}

// A tier change re-reasons an identity's decision; every other finding's
// fingerprint carries no privilege part.
func TestFingerprint_PrivilegeTierOnlyForIdentities(t *testing.T) {
	assert.Contains(t, ContextPack{PrivilegeTier: "standard"}.fingerprintExtra(), "priv:tier=standard")
	assert.NotEqual(t, ContextPack{PrivilegeTier: "standard"}.fingerprintExtra(), ContextPack{PrivilegeTier: PrivilegeUnknown}.fingerprintExtra())
	for _, part := range (ContextPack{}).fingerprintExtra() {
		assert.NotContains(t, part, "priv:tier")
	}
}
