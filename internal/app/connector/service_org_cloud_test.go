package connector

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

const tenantID = "11111111-1111-1111-1111-111111111111"
const subscriptionID = "22222222-2222-2222-2222-222222222222"
const clientID = "33333333-3333-3333-3333-333333333333"
const gcpParent = "organizations/123"

func TestCloudOrgValidation(t *testing.T) {
	cases := []struct {
		name  string
		typ   Type
		cfg   map[string]string
		valid bool
	}{
		{"gcp parent", TypeGCPOrg, map[string]string{GCPOrgKeyParent: gcpParent}, true},
		{"gcp bad parent", TypeGCPOrg, map[string]string{GCPOrgKeyParent: "organizations/x"}, false},
		{"gcp bad pattern", TypeGCPOrg, map[string]string{GCPOrgKeyParent: "folders/123", GCPOrgKeyExcludeProjectPatterns: "["}, false},
		{"gcp bad project", TypeGCPOrg, map[string]string{GCPOrgKeyParent: "folders/123", GCPOrgKeyIncludeProjects: "bad!"}, false},
		{"gcp bad json", TypeGCP, map[string]string{GCPKeyAuthMode: "service_account_json", GCPKeySAJSON: "broken"}, false},
		{"gcp missing wif", TypeGCP, map[string]string{GCPKeyAuthMode: "workload_identity_aws"}, false},
		{"gcp same identities", TypeGCP, map[string]string{GCPKeyExecuteSA: "a", GCPKeyImpersonateSA: "a"}, false},
		{"azure tenant", TypeAzureTenant, map[string]string{AzureKeyTenantID: tenantID}, true},
		{"azure bad tenant", TypeAzureTenant, map[string]string{AzureKeyTenantID: "oops"}, false},
		{"azure missing secret", TypeAzure, map[string]string{AzureKeyAuthMode: "client_secret", AzureKeyTenantID: tenantID, AzureKeyClientID: clientID}, false},
		{"azure same identity", TypeAzure, map[string]string{AzureKeyTenantID: tenantID, AzureKeyClientID: clientID, AzureKeyExecuteClientID: clientID}, false},
		{"azure subscription filter", TypeAzureTenant, map[string]string{AzureKeyTenantID: tenantID, AzureTenantKeyIncludeSubscriptions: "bad"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateConnectorAuthAndOrgConfig(tc.typ, tc.cfg)
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrInvalidConfig)
			}
		})
	}
}

func TestCloudOrgReconcileResolveAndDelete(t *testing.T) {
	cases := []struct {
		typ, child                   Type
		cfg                          map[string]string
		id, state, secretKey, secret string
	}{
		{TypeGCPOrg, TypeGCP, map[string]string{GCPOrgKeyParent: gcpParent, GCPKeyAuthMode: "service_account_json", GCPKeySAJSON: `{"type":"service_account"}`}, "project-one", "ACTIVE", GCPKeySAJSON, `{"type":"service_account"}`},
		{TypeAzureTenant, TypeAzure, map[string]string{AzureKeyTenantID: tenantID, AzureKeyAuthMode: "client_secret", AzureKeyClientID: clientID, AzureKeyClientSecret: "secret"}, subscriptionID, "Enabled", AzureKeyClientSecret, "secret"},
	}
	for _, tc := range cases {
		t.Run(string(tc.typ), func(t *testing.T) {
			ctx := context.Background()
			svc, repo := newTestService(t)
			disc := &fakeDiscoverer{accounts: []DiscoveredAccount{{ID: tc.id, Name: "named", State: tc.state}}}
			if tc.typ == TypeGCPOrg {
				svc.WithGCPOrgDiscoverer(disc)
			} else {
				svc.WithAzureTenantDiscoverer(disc)
			}
			org, err := svc.Create(ctx, tc.typ, "org", tc.cfg, "")
			require.NoError(t, err)
			r, err := svc.ReconcileOrg(ctx, org.ID)
			require.NoError(t, err)
			require.Len(t, r.Created, 1)
			stored, err := svc.getStored(ctx, r.Created[0])
			require.NoError(t, err)
			require.Equal(t, tc.child, stored.Type)
			require.NotContains(t, stored.Config, tc.secretKey)
			resolved, err := svc.Get(ctx, stored.ID)
			require.NoError(t, err)
			require.Equal(t, tc.secret, resolved.Config[tc.secretKey])
			name, err := svc.AccountName(ctx, resolved)
			require.NoError(t, err)
			require.Equal(t, "named", name)
			require.NoError(t, svc.Delete(ctx, org.ID))
			require.False(t, repo.rows[stored.ID].Enabled)
			_, err = svc.Get(ctx, stored.ID)
			require.ErrorIs(t, err, ErrOrgParentMissing)
		})
	}
}

func TestCloudOrgFiltersAndStates(t *testing.T) {
	f := parseCloudOrgFilters(TypeGCPOrg, map[string]string{GCPOrgKeyIncludeFolders: "folders/1", GCPOrgKeyExcludeProjectPatterns: "^test-"})
	for _, tc := range []struct {
		d      DiscoveredAccount
		want   OrgAccountStatus
		action childAction
	}{
		{DiscoveredAccount{ID: "project-one", State: "ACTIVE", OUPathKnown: true, OUPath: []string{"folders/1"}}, OrgAccountActive, childEnsure},
		{DiscoveredAccount{ID: "test-one", State: "ACTIVE"}, OrgAccountExcluded, childDisable},
		{DiscoveredAccount{ID: "project-one", State: "ACTIVE"}, OrgAccountUnknown, childKeep},
		{DiscoveredAccount{ID: "project-one", State: "DELETE_REQUESTED"}, OrgAccountClosed, childDisable},
		{DiscoveredAccount{ID: "project-one", State: "LIFECYCLE_STATE_UNSPECIFIED"}, OrgAccountUnknown, childKeep},
	} {
		got, _, action := planCloudAccount(TypeGCPOrg, f, &tc.d)
		require.Equal(t, tc.want, got)
		require.Equal(t, tc.action, action)
	}
	for _, state := range []string{"Disabled", "Deleted", "Warned", "PastDue"} {
		_, _, action := planCloudAccount(TypeAzureTenant, orgFilters{}, &DiscoveredAccount{State: state})
		require.Equal(t, childDisable, action)
	}
}

func TestCloudChildCredentialGuardAndWrongParent(t *testing.T) {
	for _, tc := range []struct {
		typ  Type
		keys []string
	}{{TypeGCP, []string{GCPKeySAJSON, GCPKeyWIFAudience, GCPKeySAImpersonationURL, GCPKeyOIDCTokenFile, GCPKeyAuthMode}}, {TypeAzure, []string{AzureKeyClientSecret, AzureKeyClientCertPEM, AzureKeyClientCertPassword, AzureKeyOIDCTokenFile, AzureKeyAuthMode, AzureKeyExecuteClientSecret}}} {
		for _, key := range tc.keys {
			require.ErrorIs(t, checkCloudChildConfig(tc.typ, map[string]string{key: "value"}), ErrChildStoresSecret)
		}
	}
	svc, _ := newTestService(t)
	ctx := context.Background()
	org, err := svc.Create(ctx, TypeGCPOrg, "org", map[string]string{GCPOrgKeyParent: "organizations/1"}, "")
	require.NoError(t, err)
	c := Connector{Type: TypeAzure, Config: map[string]string{ChildKeyOrgConnectorID: org.ID}}
	require.True(t, errors.Is(svc.resolveAnyManagedChild(ctx, &c), ErrOrgParentMissing))
	_, err = svc.Create(ctx, TypeGCP, "bad-ambient", map[string]string{"project_id": "project-one", GCPKeySAJSON: `{"type":"service_account"}`}, "")
	require.ErrorIs(t, err, ErrInvalidConfig)
	_, err = svc.Create(ctx, TypeAzure, "bad-ambient-az", map[string]string{"subscription_id": "sub-1", AzureKeyAuthMode: "ambient", AzureKeyClientSecret: "s"}, "")
	require.ErrorIs(t, err, ErrInvalidConfig)
}

func TestTenantSharedByOthers_SkipsOrphanedAzureChild(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	tenantID := "11111111-1111-1111-1111-111111111111"
	subA := "22222222-2222-2222-2222-222222222222"
	subB := "33333333-3333-3333-3333-333333333333"
	svc.WithAzureTenantDiscoverer(&fakeDiscoverer{accounts: []DiscoveredAccount{{ID: subA, Name: "a", State: "Enabled"}}})
	parent, err := svc.Create(ctx, TypeAzureTenant, "az-parent", map[string]string{AzureKeyTenantID: tenantID}, "")
	require.NoError(t, err)
	_, err = svc.ReconcileOrg(ctx, parent.ID)
	require.NoError(t, err)
	// Delete parent so subA becomes a disabled orphaned child.
	require.NoError(t, svc.Delete(ctx, parent.ID))
	// Purging another Azure connector must not fail with ErrOrgParentMissing.
	other, err := svc.Create(ctx, TypeAzure, "az-standalone", map[string]string{"subscription_id": subB}, "")
	require.NoError(t, err)
	svc.WithPurge(&fakeAssetPurger{idsByAccount: map[string][]string{}, metadata: map[string]map[string]string{
		"/subscriptions/" + subB: {azureTenantSettingsAccountKey: "azure-tenant:" + tenantID + ":app"},
	}}, &fakeFindingResolver{})
	_, err = svc.PurgeAndDelete(ctx, other.ID)
	require.NoError(t, err)
}
