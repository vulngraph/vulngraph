package identity

import (
	"slices"
	"time"
)

// UnlistedGrace is how far a role's last sighting may trail its account's
// newest complete role listing before the role reads as absent from it:
// forget.ConfirmWindow (two complete listings apart) plus forget.StampLag (an
// unchanged row's stamp trails its sweep by up to the restamp interval).
// TestUnlistedGraceMatchesTheRetirementWindow pins it to both.
const UnlistedGrace = 8 * time.Hour

// markUnlisted sets Unlisted on every role whose account's role listing was
// read in full (a row carrying role_listing_complete) more than UnlistedGrace
// after the role was last seen. Such a role was absent from complete
// listings for that long: it is very likely deleted and waiting on the
// sync's retirement, which needs two successful sweeps. It is not proof (a
// sweep whose write was cut leaves the rows after the cut on their older
// stamp), so the census reports it as unknown, never drops it. An account
// with no complete listing marks nothing: absence there is not evidence.
func markUnlisted(roles []Role) {
	newest := map[string]time.Time{}
	for _, r := range roles {
		if r.ListedComplete && r.AccountID != "" && r.LastSeen.After(newest[r.AccountID]) {
			newest[r.AccountID] = r.LastSeen
		}
	}
	for i := range roles {
		listed, ok := newest[roles[i].AccountID]
		roles[i].Unlisted = ok && roles[i].LastSeen.Add(UnlistedGrace).Before(listed)
	}
}

// unreadRoleAccounts lists, sorted, the AWS accounts swept within StaleAfter
// whose role listing their recent sweeps did not read in full: no role of the
// account came from a complete listing, or the newest one trails the
// account's newest sweep (swept, its account or region settings sighting) by more
// than UnlistedGrace. Such an account's roles are missing or from an older
// listing, so a role count over it is a floor. An account no longer swept is
// left to the staleness report.
func unreadRoleAccounts(roles []Role, swept map[string]time.Time, now time.Time) []string {
	listed := map[string]time.Time{}
	for _, r := range roles {
		if r.ListedComplete && r.LastSeen.After(listed[r.AccountID]) {
			listed[r.AccountID] = r.LastSeen
		}
	}
	out := []string{}
	for account, at := range swept {
		if IsStale(at, now) {
			continue
		}
		if l, ok := listed[account]; !ok || l.Add(UnlistedGrace).Before(at) {
			out = append(out, account)
		}
	}
	slices.Sort(out)
	return out
}
