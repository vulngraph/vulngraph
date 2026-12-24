package identity

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnconfirmedReason(t *testing.T) {
	cases := []struct {
		name string
		in   AdminSignal
		want string
	}{
		{"no grant seen", AdminSignal{Stamped: true, TierSource: tierSourceOrgPolicyUnread}, ""},
		{"confirmed admin", AdminSignal{Grant: true, Stamped: true, Known: true, IsAdmin: true}, ""},
		{"confirmed not admin (a boundary caps it)", AdminSignal{Grant: true, Stamped: true, Known: true}, ""},
		{"SCPs unread", AdminSignal{Grant: true, Stamped: true, TierSource: tierSourceOrgPolicyUnread}, AdminReasonSCPsUnread},
		{"approximate grant", AdminSignal{Grant: true, Stamped: true, TierSource: "ciem"}, AdminReasonGrantUnresolved},
		{"no tier source either", AdminSignal{Grant: true, Stamped: true}, AdminReasonGrantUnresolved},
		{"never stamped", AdminSignal{Grant: true}, AdminReasonNotEvaluated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, unconfirmedReason(tc.in))
		})
	}
}

// The production shape: no principal is a confirmed admin because the SCPs
// were never read, and the census must say so instead of reporting zero admins.
func TestBuildCensus_AdminGrantsUnconfirmedBySCPsAreListed(t *testing.T) {
	scpUnread := AdminSignal{Grant: true, Stamped: true, TierSource: tierSourceOrgPolicyUnread}
	r1 := role("111122223333", "OrganizationAccountAccessRole", fresh())
	r1.Admin = scpUnread
	r2 := role("111122223333", "deploy-admin", fresh())
	r2.Admin = AdminSignal{Grant: true, Stamped: true, TierSource: "ciem"}
	r3 := role("444455556666", "confirmed-admin", fresh())
	r3.Admin = AdminSignal{Grant: true, Stamped: true, Known: true, IsAdmin: true}
	r4 := role("444455556666", "reader", fresh())
	r4.Admin = AdminSignal{Stamped: true, Known: true}
	u := principal("444455556666", "break-glass", true)
	u.Admin = scpUnread

	c := buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}, Roles: []Role{r2, r4, r1, r3}, Principals: []Principal{u}}, censusNow)

	assert.Equal(t, 1, c.Admins.Confirmed, "a confirmed admin is counted apart")
	assert.Equal(t, 3, c.Admins.Unconfirmed)
	assert.Equal(t, map[string]int{AdminReasonSCPsUnread: 2, AdminReasonGrantUnresolved: 1}, c.Admins.UnconfirmedByReason)
	assert.Equal(t, "2 principals hold an admin grant, unconfirmed: SCPs unread; "+
		"1 principal holds an admin grant, unconfirmed: the grant is conditional or approximate", c.Admins.Summary)
	assert.Contains(t, c.Admins.UnknownReason, "SCPs that may cap them were not read")
	assert.Contains(t, c.Admins.Remedy, "ListPoliciesForTarget")
	require.Len(t, c.Admins.Principals, 3)
	assert.Equal(t, []string{r1.ID, u.ID, r2.ID}, []string{c.Admins.Principals[0].ID, c.Admins.Principals[1].ID, c.Admins.Principals[2].ID},
		"SCP-gated first, then by account")
	assert.Equal(t, "iam_user", c.Admins.Principals[1].Type)
	assert.False(t, c.Admins.PrincipalsTruncated)
}

func TestBuildCensus_AdminListIsBoundedAndSaysSo(t *testing.T) {
	var roles []Role
	for i := range maxAdminPrincipals + 5 {
		r := role("111122223333", fmt.Sprintf("admin-%03d", i), fresh())
		r.Admin = AdminSignal{Grant: true, Stamped: true, TierSource: tierSourceOrgPolicyUnread}
		roles = append(roles, r)
	}
	c := buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}, Roles: roles}, censusNow)

	assert.Equal(t, maxAdminPrincipals+5, c.Admins.Unconfirmed, "the count is the whole population")
	assert.Len(t, c.Admins.Principals, maxAdminPrincipals)
	assert.True(t, c.Admins.PrincipalsTruncated)
}

func TestBuildCensus_NoUnconfirmedAdminsSaysNothing(t *testing.T) {
	c := buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}}, censusNow)

	assert.Zero(t, c.Admins.Unconfirmed)
	assert.Empty(t, c.Admins.Summary)
	assert.Empty(t, c.Admins.Remedy)
	b, err := json.Marshal(c.Admins)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"principals":[]`)
}

func TestIdentityQueriesReadTheAdminSignal(t *testing.T) {
	for _, q := range []string{identityPrincipals, identityRoles} {
		assert.Contains(t, q, adminSignalColumns)
	}
}
