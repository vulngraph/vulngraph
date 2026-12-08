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
		where      string
		subjects   []subject
	}{
		{name: "group by name", text: "Allow group Admins to manage all-resources in tenancy", ok: true, verb: "manage", res: "all-resources", tenancy: true, subjects: []subject{{kind: "group", name: "Admins"}}},
		{name: "several groups with ids", text: "allow group id ocid1.group.a, Ops to manage users in tenancy", ok: true, verb: "manage", res: "users", tenancy: true, subjects: []subject{{kind: "group", id: "ocid1.group.a"}, {kind: "group", name: "Ops"}}},
		{name: "default domain qualifier is dropped", text: "Allow group 'Default'/'Administrators' to manage all-resources in tenancy", ok: true, verb: "manage", res: "all-resources", tenancy: true, subjects: []subject{{kind: "group", name: "Administrators"}}},
		{name: "other domain qualifier is kept", text: "Allow group 'Other'/'Administrators' to manage all-resources in tenancy", ok: true, verb: "manage", res: "all-resources", tenancy: true, subjects: []subject{{kind: "group", name: "Other/Administrators"}}},
		{name: "where clause", text: "Allow group G to manage groups in tenancy where target.group.name != 'Administrators'", ok: true, verb: "manage", res: "groups", tenancy: true, where: "target.group.name != 'Administrators'", subjects: []subject{{kind: "group", name: "G"}}},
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
		{name: "read and inspect verbs are out of scope", statements: []string{"Allow group Aud to read all-resources in tenancy", "Allow group Aud to inspect users in tenancy"}},
		{name: "use users is a grant", statements: []string{"Allow group IAM to use users in tenancy"}, adminUpdate: []string{"IAM"}},
		{name: "use groups is a grant", statements: []string{"Allow group IAM to use groups in tenancy"}, adminUpdate: []string{"IAM"}},
		{name: "use all-resources is not unrestricted manage", statements: []string{"Allow group Ops to use all-resources in tenancy"}, adminUpdate: []string{"Ops"}},
		{name: "use users excluding administrators", statements: []string{"Allow group IAM to use users in tenancy where target.group.name != 'Administrators'"}},
		{name: "equality with Administrators targets exactly the group", statements: []string{"Allow group IAM to manage groups in tenancy where target.group.name = 'Administrators'"}, adminUpdate: []string{"IAM"}},
		{name: "equality with another group is no exclusion", statements: []string{"Allow group IAM to manage groups in tenancy where target.group.name = 'Devs'"}, adminUpdate: []string{"IAM"}},
		{name: "exclusion of another group is no exclusion", statements: []string{"Allow group IAM to manage groups in tenancy where target.group.name != 'Devs'"}, adminUpdate: []string{"IAM"}},
		{name: "double quotes, case and spacing", statements: []string{`Allow group IAM to manage users in tenancy WHERE Target.Group.Name!="administrators"`}},
		{name: "exclusion inside an all list", statements: []string{"Allow group IAM to manage groups in tenancy where all {target.group.name != 'Administrators', request.region = 'fra'}"}},
		{name: "exclusion inside an any list excludes nothing", statements: []string{"Allow group IAM to manage groups in tenancy where any {target.group.name != 'Administrators', request.region = 'fra'}"}, adminUpdate: []string{"IAM"}},
		{name: "exclusion by the administrators group id", statements: []string{"Allow group IAM to manage users in tenancy where target.group.id != 'ocid1.group.admin'"}},
		{name: "exclusion by another group id", statements: []string{"Allow group IAM to manage users in tenancy where target.group.id != 'ocid1.group.other'"}, adminUpdate: []string{"IAM"}},
		{name: "equality on the group id is no exclusion", statements: []string{"Allow group IAM to manage users in tenancy where target.group.id = 'ocid1.group.admin'"}, adminUpdate: []string{"IAM"}},
		{name: "all list with a group id exclusion", statements: []string{`Allow group IAM to manage groups in tenancy where all {target.group.id != "ocid1.group.admin", request.region = 'fra'}`}},
		{name: "any list with a group id exclusion", statements: []string{"Allow group IAM to manage groups in tenancy where any {target.group.id != 'ocid1.group.admin', request.region = 'fra'}"}, adminUpdate: []string{"IAM"}},
		{name: "a clause the parser cannot read is no exclusion", statements: []string{"Allow group IAM to manage groups in tenancy where not target.group.name = 'Administrators'"}, adminUpdate: []string{"IAM"}},
		{name: "a where clause hides manage all-resources from the unrestricted list", statements: []string{"Allow group Ops to manage all-resources in tenancy where target.group.name != 'Administrators'"}},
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
