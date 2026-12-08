package oci

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var testNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func daysAgo(n int) string { return testNow.AddDate(0, 0, -n).Format(time.RFC3339) }

const userRow = `{"id":"u1","name":"alice","lifecycleState":"ACTIVE","isMfaActivated":false,"capabilities":{"canUseConsolePassword":true}}`

func TestReadUsers(t *testing.T) {
	cfg := testConfig(t)
	key := func(state string, age int) string {
		return fmt.Sprintf(`{"id":"k","lifecycleState":"%s","timeCreated":"%s"}`, state, daysAgo(age))
	}
	tests := []struct {
		name    string
		routes  []route
		admins  map[string]bool
		meta    map[string]string
		absent  []string
		partial bool
	}{
		{
			name: "credentials dated from the oldest active key",
			routes: []route{
				ok("/users/u1/apiKeys", "["+key("ACTIVE", 100)+","+key("ACTIVE", 10)+","+key("INACTIVE", 400)+"]"),
				ok("/users/u1/customerSecretKeys", "["+key("ACTIVE", 91)+"]"),
				ok("/users/u1/authTokens", "[]"),
				ok("/users", "["+userRow+`,{"id":"gone","lifecycleState":"DELETED"}]`),
			},
			admins: map[string]bool{"u1": true},
			meta: map[string]string{"local": "true", "console_password": "true", "mfa_activated": "false", "tenancy_admin": "true",
				"api_key_count": "2", "api_key_max_age_days": "100", "secret_key_max_age_days": "91", "auth_token_max_age_days": "0"},
		},
		{
			name: "denied credential reads leave their keys absent",
			routes: []route{
				denied("/users/u1/apiKeys"), ok("/users/u1/customerSecretKeys", "[]"), denied("/users/u1/authTokens"),
				ok("/users", `[{"id":"u1","name":"alice","lifecycleState":"ACTIVE","identityProviderId":"idp"}]`),
			},
			meta:    map[string]string{"local": "false", "secret_key_max_age_days": "0"},
			absent:  []string{"api_key_count", "api_key_max_age_days", "auth_token_max_age_days", "tenancy_admin", "console_password", "mfa_activated"},
			partial: true,
		},
		{
			name: "undated key is unreadable, not zero",
			routes: []route{
				ok("/users/u1/apiKeys", `[{"id":"k","lifecycleState":"ACTIVE"}]`), ok("/users/u1/customerSecretKeys", "[]"), ok("/users/u1/authTokens", "[]"),
				ok("/users", "["+userRow+"]"),
			},
			absent:  []string{"api_key_count", "api_key_max_age_days"},
			partial: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := serve(t, tt.routes...)
			c := fakeClients(t, cfg, srv)
			users, partial, err := readUsers(context.Background(), c.identity, cfg, tt.admins, testNow)
			require.NoError(t, err)
			require.Equal(t, tt.partial, partial)
			require.Len(t, users, 1)
			require.Equal(t, "oci_user", users[0].Type)
			for k, v := range tt.meta {
				require.Equal(t, v, users[0].Metadata[k], k)
			}
			for _, k := range tt.absent {
				require.NotContains(t, users[0].Metadata, k)
			}
		})
	}
}

func TestReadUsersListErrorsAndEmpty(t *testing.T) {
	cfg := testConfig(t)
	c := fakeClients(t, cfg, serve(t, denied("/users")))
	_, _, err := readUsers(context.Background(), c.identity, cfg, nil, testNow)
	require.Error(t, err)

	c = fakeClients(t, cfg, serve(t, ok("/users", "[]")))
	users, partial, err := readUsers(context.Background(), c.identity, cfg, nil, testNow)
	require.NoError(t, err)
	require.False(t, partial)
	require.Empty(t, users)
}

func TestTenancyIdentityReads(t *testing.T) {
	cfg := testConfig(t)
	t.Run("administrators group and policies", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t,
			ok("/groups", `[{"id":"g1","name":"Devs","lifecycleState":"ACTIVE"},{"id":"g2","name":"administrators","lifecycleState":"ACTIVE"}]`),
			ok("/policies", `[{"lifecycleState":"ACTIVE","statements":["Allow group Devs to manage all-resources in tenancy","Allow group id g2 to manage all-resources in tenancy"]},
				{"lifecycleState":"INACTIVE","statements":["Allow group Ghosts to manage all-resources in tenancy"]}]`)))
		id, err := adminGroupID(context.Background(), c.identity, "tenant")
		require.NoError(t, err)
		require.Equal(t, "g2", id)
		kv, err := policyEvidence(context.Background(), c.identity, "tenant", id)
		require.NoError(t, err)
		require.Equal(t, map[string]string{"all_resources_manage_principals": "Devs", "admin_group_update_principals": "Devs"}, kv)
	})
	t.Run("a tenancy without policies observed none", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, ok("/policies", "[]")))
		kv, err := policyEvidence(context.Background(), c.identity, "tenant", "g2")
		require.NoError(t, err)
		require.Equal(t, map[string]string{"all_resources_manage_principals": "", "admin_group_update_principals": ""}, kv)
	})
	t.Run("denied reads return errors", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, denied("/groups"), denied("/policies"), denied("/authenticationPolicies"), denied("/tagDefaults"), denied("/userGroupMemberships")))
		_, err := adminGroupID(context.Background(), c.identity, "tenant")
		require.Error(t, err)
		_, err = policyEvidence(context.Background(), c.identity, "tenant", "g")
		require.Error(t, err)
		_, err = passwordPolicy(context.Background(), c.identity, "tenant")
		require.Error(t, err)
		_, err = tagDefaultEvidence(context.Background(), c.identity, "tenant")
		require.Error(t, err)
		_, err = adminMembers(context.Background(), c.identity, "tenant", "g")
		require.Error(t, err)
	})
	t.Run("no Administrators group is an error", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, ok("/groups", `[{"id":"g1","name":"Devs","lifecycleState":"ACTIVE"}]`)))
		_, err := adminGroupID(context.Background(), c.identity, "tenant")
		require.Error(t, err)
	})
	t.Run("password policy", func(t *testing.T) {
		for name, tt := range map[string]struct {
			policy     string
			complexity string
			stated     bool
		}{
			"neither required":      {`"isNumericCharactersRequired":false,"isSpecialCharactersRequired":false`, "false", true},
			"numeric required":      {`"isNumericCharactersRequired":true,"isSpecialCharactersRequired":false`, "true", true},
			"special required":      {`"isNumericCharactersRequired":false,"isSpecialCharactersRequired":true`, "true", true},
			"special only stated":   {`"isSpecialCharactersRequired":true`, "true", true},
			"one false, one absent": {`"isNumericCharactersRequired":false`, "", false},
			"neither stated":        {`"minimumPasswordLength":12`, "", false},
		} {
			t.Run(name, func(t *testing.T) {
				c := fakeClients(t, cfg, serve(t, ok("/authenticationPolicies", `{"compartmentId":"tenant","passwordPolicy":{"minimumPasswordLength":12,`+tt.policy+`}}`)))
				kv, err := passwordPolicy(context.Background(), c.identity, "tenant")
				require.NoError(t, err)
				require.Equal(t, "12", kv["password_min_length"])
				got, present := kv["password_numeric_or_special_required"]
				require.Equal(t, tt.stated, present)
				require.Equal(t, tt.complexity, got)
			})
		}
		c := fakeClients(t, cfg, serve(t, ok("/authenticationPolicies", `{"compartmentId":"tenant","passwordPolicy":{"minimumPasswordLength":12}}`)))
		kv, err := passwordPolicy(context.Background(), c.identity, "tenant")
		require.NoError(t, err)
		require.Equal(t, "12", kv["password_min_length"])
		c = fakeClients(t, cfg, serve(t, ok("/authenticationPolicies", `{"compartmentId":"tenant"}`)))
		_, err = passwordPolicy(context.Background(), c.identity, "tenant")
		require.Error(t, err)
	})
	t.Run("tag defaults count only the principal name value", func(t *testing.T) {
		for name, tt := range map[string]struct{ body, want string }{
			"none":                  {"[]", "0"},
			"another value":         {`[{"id":"t1","lifecycleState":"ACTIVE","value":"finance"}]`, "0"},
			"principal name":        {`[{"id":"t1","lifecycleState":"ACTIVE","value":"${iam.principal.name}"}]`, "1"},
			"surrounding space":     {`[{"id":"t1","lifecycleState":"ACTIVE","value":" ${iam.principal.name} "}]`, "1"},
			"inactive default":      {`[{"id":"t1","lifecycleState":"INACTIVE","value":"${iam.principal.name}"}]`, "0"},
			"mixed":                 {`[{"id":"t1","lifecycleState":"ACTIVE","value":"x"},{"id":"t2","lifecycleState":"ACTIVE","value":"${iam.principal.name}"}]`, "1"},
			"value not returned":    {`[{"id":"t1","lifecycleState":"ACTIVE"}]`, "0"},
			"principal id variable": {`[{"id":"t1","lifecycleState":"ACTIVE","value":"${iam.principal.id}"}]`, "0"},
		} {
			t.Run(name, func(t *testing.T) {
				c := fakeClients(t, cfg, serve(t, ok("/tagDefaults", tt.body)))
				kv, err := tagDefaultEvidence(context.Background(), c.identity, "tenant")
				require.NoError(t, err)
				require.Equal(t, tt.want, kv["tag_default_principal_name_count"])
			})
		}
	})
	t.Run("administrator members", func(t *testing.T) {
		c := fakeClients(t, cfg, serve(t, ok("/userGroupMemberships", `[{"userId":"u1","lifecycleState":"ACTIVE"},{"userId":"u2","lifecycleState":"INACTIVE"}]`)))
		m, err := adminMembers(context.Background(), c.identity, "tenant", "g")
		require.NoError(t, err)
		require.Equal(t, map[string]bool{"u1": true}, m)
	})
}
