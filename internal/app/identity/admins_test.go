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
		{"no grant seen", AdminSignal{Stamped: true, Known: true}, ""},
		{"only SCPs unread (admin_unless_scp)", AdminSignal{Stamped: true, TierSource: tierSourceOrgPolicyUnread, UnlessSCP: true, AdminGrant: true}, AdminReasonSCPsUnread},
		// The live shape: an SSO admin role whose AdministratorAccess sits beside
		// a conditional Deny, in an account whose SCPs are unread. CIEM stamps
		// no admin_unless_scp (reading the SCPs would not settle it), so it is
		// an unresolved grant, as its asset and graph node say, not SCP-gated.
		{"admin-wide grant CIEM leaves unknown beside unread SCPs", AdminSignal{Stamped: true, TierSource: tierSourceOrgPolicyUnread, AdminGrant: true}, AdminReasonGrantUnresolved},
		{"SCPs unread, no admin-wide grant", AdminSignal{Stamped: true, TierSource: tierSourceOrgPolicyUnread}, ""},
		{"SCPs unread before CIEM stamped, no hint", AdminSignal{TierSource: tierSourceOrgPolicyUnread}, ""},
		{"confirmed admin", AdminSignal{Grant: true, Stamped: true, Known: true, IsAdmin: true}, ""},
		{"confirmed not admin (a boundary caps it)", AdminSignal{Grant: true, Stamped: true, Known: true}, ""},
		{"collector hint, CIEM stamped no admin_unless_scp", AdminSignal{Grant: true, Stamped: true, TierSource: tierSourceOrgPolicyUnread}, AdminReasonGrantUnresolved},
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
	scpUnread := AdminSignal{Grant: true, Stamped: true, TierSource: tierSourceOrgPolicyUnread, UnlessSCP: true, AdminGrant: true}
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
	assert.Equal(t, "2 principals: admin-wide grant, unconfirmed: SCPs unread; "+
		"1 principal: approximate admin-wide grant, unconfirmed", c.Admins.Summary)
	assert.Contains(t, c.Admins.UnknownReason, "only the organization's SCPs, which were not read, may cap them")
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
		r.Admin = AdminSignal{Grant: true, Stamped: true, TierSource: tierSourceOrgPolicyUnread, UnlessSCP: true, AdminGrant: true}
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

func TestUnknownReason(t *testing.T) {
	cases := []struct {
		name string
		in   AdminSignal
		want string
	}{
		{"a grant is unconfirmed, not unknown", AdminSignal{Grant: true, Stamped: true, TierSource: tierSourceNoPermData}, ""},
		{"known not admin", AdminSignal{Stamped: true, Known: true}, ""},
		{"permission set unread", AdminSignal{Stamped: true, TierSource: tierSourceNoPermData}, AdminUnknownPoliciesUnread},
		{"unread before CIEM stamped", AdminSignal{TierSource: tierSourceNoPermData}, AdminUnknownPoliciesUnread},
		{"a policy could not be evaluated", AdminSignal{Stamped: true, TierSource: tierSourcePolicyUnevaluable}, AdminUnknownUnevaluable},
		{"unknown for an unnamed reason", AdminSignal{Stamped: true, TierSource: "ciem"}, AdminUnknownUnevaluable},
		{"never evaluated", AdminSignal{}, AdminUnknownNotEvaluated},
		{"an SCP-gated admin is counted as unconfirmed, not unknown", AdminSignal{Stamped: true, TierSource: tierSourceOrgPolicyUnread, UnlessSCP: true, AdminGrant: true}, ""},
		{"an admin-wide grant is counted as unconfirmed, not unknown", AdminSignal{Stamped: true, TierSource: tierSourceOrgPolicyUnread, AdminGrant: true}, ""},
		{"SCPs unread, no admin-wide grant: its own policies were not read", AdminSignal{Stamped: true, TierSource: tierSourceOrgPolicyUnread}, AdminUnknownPoliciesUnread},
		{"SCPs unread before CIEM stamped", AdminSignal{TierSource: tierSourceOrgPolicyUnread}, AdminUnknownNotEvaluated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, unknownReason(tc.in))
		})
	}
}

// Zero confirmed and zero unconfirmed must not read as "no admins" while some
// principals' policies were never read or could not be evaluated.
func TestBuildCensus_AdminStatusItCouldNotEvaluateIsCounted(t *testing.T) {
	r1 := role("111122223333", "partial-read", fresh())
	r1.Admin = AdminSignal{Stamped: true, TierSource: tierSourceNoPermData}
	r2 := role("111122223333", "bad-policy", fresh())
	r2.Admin = AdminSignal{Stamped: true, TierSource: tierSourcePolicyUnevaluable}
	r3 := role("111122223333", "reader", fresh())
	r3.Admin = AdminSignal{Stamped: true, Known: true}
	u := principal("111122223333", "new-user", true)
	root := principal("111122223333", "root", true) // root is its own class, never an unevaluated grant

	c := buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}, Roles: []Role{r1, r2, r3}, Principals: []Principal{u, root}}, censusNow)

	assert.Zero(t, c.Admins.Confirmed)
	assert.Zero(t, c.Admins.Unconfirmed)
	assert.Equal(t, 3, c.Admins.Unknown)
	assert.Equal(t, map[string]int{AdminUnknownPoliciesUnread: 1, AdminUnknownUnevaluable: 1, AdminUnknownNotEvaluated: 1}, c.Admins.UnknownByReason)
	assert.Equal(t, "admin status unknown for 1 principal: policies unread; "+
		"admin status unknown for 1 principal: policies could not be evaluated; "+
		"admin status unknown for 1 principal: not evaluated yet", c.Admins.Summary)
	assert.Contains(t, c.Admins.UnknownReason, "not fully read")
	assert.Empty(t, c.Admins.Remedy, "no SCP gap, so the SCP remedy does not apply")

	// Alongside unconfirmed grants, the summary names both.
	r4 := role("111122223333", "admin", fresh())
	r4.Admin = AdminSignal{Grant: true, Stamped: true, TierSource: tierSourceOrgPolicyUnread}
	c = buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}, Roles: []Role{r1, r4}}, censusNow)
	assert.Equal(t, 1, c.Admins.Unconfirmed)
	assert.Equal(t, 1, c.Admins.Unknown)
	assert.Equal(t, "1 principal: admin-wide grant, unconfirmed: SCPs unread; admin status unknown for 1 principal: policies unread", c.Admins.Summary)
}

func TestIdentityQueriesReadTheAdminSignal(t *testing.T) {
	for _, q := range []string{identityPrincipals, identityRoles} {
		assert.Contains(t, q, adminSignalColumns)
	}
}

// The collector's admin hint is off for AdministratorAccess beside any Deny,
// and for a conditional or near-wildcard grant. CIEM still withheld the verdict
// over unread SCPs, so the role is an unconfirmed admin, never counted nowhere.
func TestBuildCensus_AdminWithADenyAndSCPsUnreadIsUnconfirmed(t *testing.T) {
	r := role("111122223333", "AdministratorAccess-with-deny", fresh())
	r.Admin = AdminSignal{Stamped: true, TierSource: tierSourceOrgPolicyUnread}

	c := buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}, Roles: []Role{r}}, censusNow)

	assert.Zero(t, c.Admins.Confirmed)
	assert.Equal(t, 1, c.Admins.Unconfirmed)
	assert.Equal(t, map[string]int{AdminReasonSCPsUnread: 1}, c.Admins.UnconfirmedByReason)
	assert.Zero(t, c.Admins.Unknown, "counted once, as unconfirmed")
	require.Len(t, c.Admins.Principals, 1)
	assert.Equal(t, r.ID, c.Admins.Principals[0].ID)
	assert.Equal(t, AdminReasonSCPsUnread, c.Admins.Principals[0].Reason)
}
