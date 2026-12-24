package asset

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdminVerdict(t *testing.T) {
	for _, tc := range []struct {
		name         string
		provider     Provider
		typ          string
		meta         map[string]string
		admin, known bool
	}{
		{"admin role", ProviderAWS, "iam_role", map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "true"}, true, true},
		{"admin user", ProviderAWS, "iam_user", map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "true"}, true, true},
		{"known not admin", ProviderAWS, "iam_role", map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "false"}, false, true},
		{"never stamped", ProviderAWS, "iam_role", nil, false, false},
		{"stamped unknown", ProviderAWS, "iam_role", map[string]string{MetaAdminKnown: "false"}, false, false},
		{"stale is_admin under an unknown stamp", ProviderAWS, "iam_role", map[string]string{MetaAdminKnown: "false", MetaIsAdmin: "true"}, false, false},
		{"group: not stated", ProviderAWS, "iam_group", map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "true"}, false, false},
		{"gcp: not stated", ProviderGCP, "gcp_service_account", map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "true"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admin, known := AdminVerdict(Asset{Provider: tc.provider, Type: tc.typ, Metadata: tc.meta})
			require.Equal(t, tc.known, known)
			require.Equal(t, tc.admin, admin)
		})
	}
}

// The asset response states admin_known on every AWS role and user, is_admin
// only beside admin_known = true, and neither on any other asset.
func TestAssetResponse_AdminSignal(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    Asset
		want map[string]any // the admin keys present on the wire
	}{
		{"admin role", Asset{ID: "r", Type: "iam_role", Provider: ProviderAWS, Metadata: map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "true"}},
			map[string]any{"admin_known": true, "is_admin": true}},
		{"admin role with narrow denies", Asset{ID: "r", Type: "iam_role", Provider: ProviderAWS,
			Metadata: map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "true", MetaAdminDenies: "organizations:LeaveOrganization"}},
			map[string]any{"admin_known": true, "is_admin": true, "admin_denies": "organizations:LeaveOrganization"}},
		{"stale deny note on a non-admin", Asset{ID: "r", Type: "iam_role", Provider: ProviderAWS,
			Metadata: map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "false", MetaAdminDenies: "s3:DeleteBucket"}},
			map[string]any{"admin_known": true, "is_admin": false}},
		{"known not admin user", Asset{ID: "u", Type: "iam_user", Provider: ProviderAWS, Metadata: map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "false"}},
			map[string]any{"admin_known": true, "is_admin": false}},
		{"unknown role", Asset{ID: "r", Type: "iam_role", Provider: ProviderAWS, Metadata: map[string]string{MetaAdminKnown: "false", MetaIsAdmin: "true"}},
			map[string]any{"admin_known": false}},
		{"never stamped role", Asset{ID: "r", Type: "iam_role", Provider: ProviderAWS}, map[string]any{"admin_known": false}},
		{"admin unless the unread SCPs", Asset{ID: "r", Type: "iam_role", Provider: ProviderAWS, Metadata: map[string]string{MetaAdminKnown: "false", MetaAdminUnlessSCP: "true"}},
			map[string]any{"admin_known": false, "admin_unless_scp": true}},
		{"stale admin_unless_scp under a known stamp", Asset{ID: "r", Type: "iam_role", Provider: ProviderAWS,
			Metadata: map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "false", MetaAdminUnlessSCP: "true"}},
			map[string]any{"admin_known": true, "is_admin": false}},
		{"bucket", Asset{ID: "b", Type: "s3_bucket", Provider: ProviderAWS}, map[string]any{}},
		{"gcp service account", Asset{ID: "sa", Type: "gcp_service_account", Provider: ProviderGCP, Metadata: map[string]string{MetaAdminKnown: "true", MetaIsAdmin: "true"}},
			map[string]any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(toAssetResponse(tc.a, AssetRisk{}, true))
			require.NoError(t, err)
			var got map[string]any
			require.NoError(t, json.Unmarshal(b, &got))
			present := map[string]any{}
			for _, k := range []string{"admin_known", "is_admin", "admin_denies", "admin_unless_scp"} {
				if v, ok := got[k]; ok {
					present[k] = v
				}
			}
			require.Equal(t, tc.want, present)
		})
	}
}
