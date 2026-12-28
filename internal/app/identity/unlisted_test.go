package identity

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/forget"
)

// The grace is the retirement path's own confirmation: two complete listings
// ConfirmWindow apart, each stamp trailing its sweep by up to StampLag.
func TestUnlistedGraceMatchesTheRetirementWindow(t *testing.T) {
	require.Equal(t, forget.ConfirmWindow+forget.StampLag, UnlistedGrace)
}

func TestMarkUnlisted(t *testing.T) {
	listing := time.Date(2026, 12, 26, 14, 46, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		roles []Role
		want  []bool
	}{
		{"absent from a complete listing for days", []Role{
			{AccountID: "a", ListedComplete: true, LastSeen: listing},
			{AccountID: "a", LastSeen: listing.Add(-50 * time.Hour)},
		}, []bool{false, true}},
		{"an unchanged row's stamp within the grace", []Role{
			{AccountID: "a", ListedComplete: true, LastSeen: listing},
			{AccountID: "a", ListedComplete: true, LastSeen: listing.Add(-UnlistedGrace)},
		}, []bool{false, false}},
		{"no complete listing in the account is no evidence", []Role{
			{AccountID: "a", LastSeen: listing},
			{AccountID: "a", LastSeen: listing.Add(-50 * time.Hour)},
		}, []bool{false, false}},
		{"another account's listing says nothing", []Role{
			{AccountID: "a", ListedComplete: true, LastSeen: listing},
			{AccountID: "b", LastSeen: listing.Add(-50 * time.Hour)},
		}, []bool{false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			markUnlisted(tc.roles)
			got := make([]bool, len(tc.roles))
			for i, r := range tc.roles {
				got[i] = r.Unlisted
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// The audit bug: roles a complete IAM listing had not returned for two days
// read "not evaluated yet" in the admin census and staleness read 0. They are
// still counted (absence is not proof of deletion) but named for what they
// are, and a role with an admin-wide grant stays an unconfirmed admin.
func TestCensus_RolesAbsentFromACompleteListing(t *testing.T) {
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	listing := now.Add(-15 * time.Hour)
	ghost := now.Add(-70 * time.Hour)
	in := censusInput{Roles: []Role{
		{ID: "live", Name: "live", AccountID: "a", ListedComplete: true, LastSeen: listing,
			Admin: AdminSignal{Stamped: true, Known: true}},
		{ID: "ghost", Name: "s3-gone-role", AccountID: "a", LastSeen: ghost,
			Admin: AdminSignal{TierSource: tierSourceOrgPolicyUnread}},
		{ID: "ghost-admin", Name: "gone-admin", AccountID: "a", LastSeen: ghost,
			Admin: AdminSignal{Stamped: true, UnlessSCP: true}},
		{ID: "unread", Name: "unread", AccountID: "b", LastSeen: ghost,
			Admin: AdminSignal{TierSource: tierSourceOrgPolicyUnread}},
	}}
	c := buildCensus(in, now)

	assert.Equal(t, 4, c.Roles.Total, "absence is not deletion: still counted")
	assert.Equal(t, 2, sumMap(c.Roles.UnlistedByClass))
	assert.Equal(t, 2, c.Staleness.UnlistedByType["iam_role"])
	assert.Equal(t, 1, c.Admins.UnknownByReason[AdminUnknownUnlisted])
	assert.Equal(t, 1, c.Admins.UnknownByReason[AdminUnknownNotEvaluated], "an account with no complete listing is still not evaluated")
	assert.Equal(t, 1, c.Admins.UnconfirmedByReason[AdminReasonSCPsUnread], "an admin-wide grant stays an unconfirmed admin")
	assert.Contains(t, c.Admins.Summary, "absent from the latest complete role listing")
}

// An account whose IAM read failed has no roles in the inventory: its zero is
// unknown, never "no roles", so the census names it and the counts read as a
// floor.
func TestBuildCensus_RoleReadCoverage(t *testing.T) {
	listed := func(acct string, at time.Time) Role {
		r := role(acct, "r-"+acct, at)
		r.ListedComplete = true
		return r
	}
	for _, tc := range []struct {
		name   string
		roles  []Role
		swept  map[string]time.Time
		unread []string
	}{
		{"every swept account listed in full", []Role{listed("111", fresh()), listed("222", fresh())},
			map[string]time.Time{"111": fresh(), "222": fresh()}, []string{}},
		{"an account whose role read failed has no roles", []Role{listed("111", fresh())},
			map[string]time.Time{"111": fresh(), "222": fresh()}, []string{"222"}},
		{"a listing that trails the sweep is from an older read", []Role{listed("111", fresh().Add(-UnlistedGrace-time.Hour))},
			map[string]time.Time{"111": fresh()}, []string{"111"}},
		{"roles not from a complete listing prove nothing", []Role{role("111", "partial", fresh())},
			map[string]time.Time{"111": fresh()}, []string{"111"}},
		{"an account no longer swept is the staleness report's", nil,
			map[string]time.Time{"111": stale()}, []string{}},
		{"no AWS account swept", nil, nil, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := buildCensus(censusInput{WorkloadRoleIDs: map[string]bool{}, Roles: tc.roles, AccountSweeps: tc.swept}, censusNow)
			assert.Equal(t, tc.unread, c.Roles.AccountsUnread)
			assert.Equal(t, len(tc.unread) == 0, c.Roles.RolesKnown)
			assert.Equal(t, len(tc.unread) > 0, c.Roles.RolesUnknownReason != "")
		})
	}
}

func sumMap(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}
