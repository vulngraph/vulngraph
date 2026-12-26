package explore

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// AdminUnconfirmedCountQuery counts the AWS roles and users an admin answer cannot
// include: their own and boundary policies grant admin, but their SCPs were
// not read, so admin_known is 0 (graphschema admin_unless_scp).
const AdminUnconfirmedCountQuery = `MATCH (r:IamRole) WHERE r.admin_known = 0 AND r.admin_unless_scp = 1
RETURN r.type AS type, count(r) AS n`

// adminUnconfirmedCaps bound the count's read: it returns one row per type,
// at most a few, so a cap well above that never cuts a row, and a result the
// engine still marks truncated is not a count.
const adminUnconfirmedCaps = 16

// AdminUnconfirmed is what an admin answer about AWS roles and users leaves
// out: the principals that hold admin policies while only their unread SCPs
// keep the verdict unknown. They are never counted as admin. Known false means
// the count could not be read, so the answer may miss them; it is never zero.
// The count is estate-wide: it is not narrowed to the question's own filters
// (an account, a name), and the note says so.
type AdminUnconfirmed struct {
	Known bool
	Roles int
	Users int
}

// Note is the sentence an answer carries for it, "" when there is nothing to
// say.
func (a AdminUnconfirmed) Note() string {
	if !a.Known {
		return "whether any AWS role or user holds admin policies with only its SCPs unread could not be read: " +
			"the answer may leave out principals whose admin is unconfirmed"
	}
	if a.Roles+a.Users == 0 {
		return ""
	}
	have := "have"
	if a.Roles+a.Users == 1 {
		have = "has"
	}
	return fmt.Sprintf("across the estate (not narrowed to this question's filters), %s %s admin policies; "+
		"admin unconfirmed because SCPs were not read (admin_unless_scp = 1), so they are not counted as admin",
		principalCount(a.Roles, a.Users), have)
}

func principalCount(roles, users int) string {
	plural := func(n int, one, many string) string {
		if n == 1 {
			return fmt.Sprintf("1 %s", one)
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	switch {
	case users == 0:
		return plural(roles, "role", "roles")
	case roles == 0:
		return plural(users, "user", "users")
	}
	return plural(roles, "role", "roles") + " and " + plural(users, "user", "users")
}

// AsksIAMAdmin reports an admin question whose query applies the AWS role and
// user admin signal (admin_known, is_admin or admin_unless_scp): the answer
// that UnconfirmedAdmins completes.
func AsksIAMAdmin(question, filterText string) bool {
	return adminFilter.terms.MatchString(filterQuestion(question)) && AppliesIAMAdmin(filterText)
}

// AppliesIAMAdmin reports a query whose filters (CypherFilterText) apply the
// AWS role and user admin signal: a caller's own Cypher or a worked example,
// whose answer UnconfirmedAdmins completes as it does an NL one.
func AppliesIAMAdmin(filterText string) bool {
	tokens := queryTokens(filterText)
	return tokens["admin_known"] || tokens["is_admin"] || tokens["admin_unless_scp"]
}

// UnconfirmedAdmins reads AdminUnconfirmed from the graph. A failed read is
// Known false, never a zero count.
func UnconfirmedAdmins(ctx context.Context, runner CypherRunner) AdminUnconfirmed {
	res, err := runner.RunCypher(ctx, AdminUnconfirmedCountQuery, adminUnconfirmedCaps, adminUnconfirmedCaps)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("explore: unconfirmed admin count unread")
		return AdminUnconfirmed{}
	}
	if res.Truncated {
		log.FromContext(ctx).Warn().Msg("explore: unconfirmed admin count cut by the engine's caps")
		return AdminUnconfirmed{}
	}
	out := AdminUnconfirmed{Known: true}
	for _, row := range res.Rows {
		n, ok := rowCount(row["n"])
		if !ok {
			log.FromContext(ctx).Warn().Any("n", row["n"]).Msg("explore: unconfirmed admin count unreadable")
			return AdminUnconfirmed{}
		}
		if row["type"] == "iam_user" {
			out.Users += n
		} else {
			out.Roles += n
		}
	}
	return out
}

// rowCount reads a count() cell: an integer from the engine, a float64 once
// it has crossed the worker RPC as JSON.
func rowCount(v any) (int, bool) {
	switch n := v.(type) {
	case int64:
		return int(n), true
	case int:
		return n, true
	case int32:
		return int(n), true
	case uint64:
		return int(n), true
	case float64:
		return int(n), true
	}
	return 0, false
}
