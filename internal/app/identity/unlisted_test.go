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

func sumMap(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}
