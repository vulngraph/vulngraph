package oci

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseStatement(t *testing.T) {
	tests := []struct {
		name, text string
		ok         bool
		verb, res  string
		tenancy    bool
		where      bool
		subjects   []subject
	}{
		{name: "group by name", text: "Allow group Admins to manage all-resources in tenancy", ok: true, verb: "manage", res: "all-resources", tenancy: true, subjects: []subject{{kind: "group", name: "Admins"}}},
		{name: "several groups with ids", text: "allow group id ocid1.group.a, Ops to manage users in tenancy", ok: true, verb: "manage", res: "users", tenancy: true, subjects: []subject{{kind: "group", id: "ocid1.group.a"}, {kind: "group", name: "Ops"}}},
		{name: "default domain qualifier is dropped", text: "Allow group 'Default'/'Administrators' to manage all-resources in tenancy", ok: true, verb: "manage", res: "all-resources", tenancy: true, subjects: []subject{{kind: "group", name: "Administrators"}}},
		{name: "other domain qualifier is kept", text: "Allow group 'Other'/'Administrators' to manage all-resources in tenancy", ok: true, verb: "manage", res: "all-resources", tenancy: true, subjects: []subject{{kind: "group", name: "Other/Administrators"}}},
		{name: "where clause", text: "Allow group G to manage groups in tenancy where target.group.name != 'Administrators'", ok: true, verb: "manage", res: "groups", tenancy: true, where: true, subjects: []subject{{kind: "group", name: "G"}}},
		{name: "compartment location", text: "Allow group G to manage all-resources in compartment dev", ok: true, verb: "manage", res: "all-resources", subjects: []subject{{kind: "group", name: "G"}}},
		{name: "any-user", text: "Allow any-user to manage all-resources in tenancy", ok: true, verb: "manage", res: "all-resources", tenancy: true, subjects: []subject{{kind: "any-user", name: "any-user"}}},
		{name: "service principals are not parsed", text: "Allow service blockstorage to use keys in tenancy"},
		{name: "empty subject", text: "Allow group to manage all-resources in tenancy"},
		{name: "garbage", text: "not a statement"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, ok := parseStatement(tt.text)
			require.Equal(t, tt.ok, ok)
			if !ok {
				return
			}
			require.Equal(t, tt.verb, s.verb)
			require.Equal(t, tt.res, s.resource)
			require.Equal(t, tt.tenancy, s.tenancy)
			require.Equal(t, tt.where, s.where)
			require.Equal(t, tt.subjects, s.subjects)
		})
	}
}

func TestPolicyGrants(t *testing.T) {
	tests := []struct {
		name         string
		statements   []string
		unrestricted []string
		adminUpdate  []string
	}{
		{name: "none", statements: nil},
		{name: "administrators are exempt by name and id", statements: []string{
			"Allow group Administrators to manage all-resources in tenancy",
			"Allow group id ocid1.group.admin to manage all-resources in tenancy"}},
		{name: "another group with full access", statements: []string{"Allow group Ops to manage all-resources in tenancy"},
			unrestricted: []string{"Ops"}, adminUpdate: []string{"Ops"}},
		{name: "identity manager without restriction", statements: []string{"Allow group IAM to manage users in tenancy"}, adminUpdate: []string{"IAM"}},
		{name: "identity manager restricted by target group", statements: []string{"Allow group IAM to manage groups in tenancy where target.group.name != 'Administrators'"}},
		{name: "unrelated where clause does not restrict group updates", statements: []string{"Allow group IAM to manage groups in tenancy where request.region = 'fra'"}, adminUpdate: []string{"IAM"}},
		{name: "compartment grants are out of scope", statements: []string{"Allow group Dev to manage all-resources in compartment dev"}},
		{name: "use and read verbs are out of scope", statements: []string{"Allow group Aud to read all-resources in tenancy", "Allow group IAM to use users in tenancy"}},
		{name: "duplicates collapse", statements: []string{"Allow group Ops to manage all-resources in tenancy", "Allow group Ops to manage all-resources in tenancy"},
			unrestricted: []string{"Ops"}, adminUpdate: []string{"Ops"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, a := policyGrants(tt.statements, "ocid1.group.admin")
			require.Equal(t, tt.unrestricted, u)
			require.Equal(t, tt.adminUpdate, a)
		})
	}
}
