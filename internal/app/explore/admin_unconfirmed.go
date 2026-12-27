package explore

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// AdminCounts are the identity census's admin counts of AWS roles and users,
// the numbers get_identity_summary and GET /api/identity/summary report:
// Unconfirmed is principals whose own policies grant admin while their
// verdict is unknown, by reason (scps_unread, grant_unresolved); Unknown is
// principals with no admin grant seen whose admin status is not established,
// by reason (not_evaluated, policies_unread, unevaluable).
type AdminCounts struct {
	Unconfirmed map[string]int
	Unknown     map[string]int
}

// AdminCensus reads AdminCounts from the identity census. cmd/graph adapts
// *identity.Service; the explore domain does not import it.
type AdminCensus interface {
	AdminCounts(ctx context.Context) (AdminCounts, error)
}

// AdminUnconfirmed is what an admin answer about AWS roles and users leaves
// out: the principals the identity census counts as unconfirmed admins, and
// those whose admin status it has not established. They are never counted as
// admin. Known false means the census could not be read, so the answer may
// miss them; it is never zero. The counts are estate-wide: they are not
// narrowed to the question's own filters (an account, a name), and the note
// says so.
type AdminUnconfirmed struct {
	Known bool
	AdminCounts
}

// Total is every principal the note names: unconfirmed, then not established.
func (a AdminUnconfirmed) Total() (unconfirmed, unknown int) {
	for _, n := range a.Unconfirmed {
		unconfirmed += n
	}
	for _, n := range a.Unknown {
		unknown += n
	}
	return unconfirmed, unknown
}

// Note is the sentence an answer carries for it, "" when there is nothing to
// say. It uses the census's numbers and reasons, so an empty answer never
// names fewer unconfirmed admins than the identity summary reports.
func (a AdminUnconfirmed) Note() string {
	if !a.Known {
		return "the identity census's admin counts could not be read: the answer may leave out AWS roles and users " +
			"whose admin is unconfirmed or not established"
	}
	unconfirmed, unknown := a.Total()
	var parts []string
	if unconfirmed > 0 {
		parts = append(parts, fmt.Sprintf("across the estate (not narrowed to this question's filters), the identity census counts %s "+
			"whose policies grant admin while their admin is unconfirmed (%s), so they are not counted as admin",
			principals(unconfirmed), byReason(a.Unconfirmed)))
	}
	if unknown > 0 {
		lead := "the admin status of %s is not established (%s), so they are not counted either"
		if unconfirmed == 0 {
			lead = "across the estate (not narrowed to this question's filters), the admin status of %s is not established (%s), " +
				"so they are not counted as admin"
		}
		parts = append(parts, fmt.Sprintf(lead, principals(unknown), byReason(a.Unknown)))
	}
	return strings.Join(parts, "; ")
}

func principals(n int) string {
	if n == 1 {
		return "1 AWS role or user"
	}
	return fmt.Sprintf("%d AWS roles and users", n)
}

// byReason renders counts by reason, largest first, then by name.
func byReason(counts map[string]int) string {
	reasons := make([]string, 0, len(counts))
	for r, n := range counts {
		if n > 0 {
			reasons = append(reasons, r)
		}
	}
	sort.Slice(reasons, func(i, j int) bool {
		if counts[reasons[i]] != counts[reasons[j]] {
			return counts[reasons[i]] > counts[reasons[j]]
		}
		return reasons[i] < reasons[j]
	})
	out := make([]string, len(reasons))
	for i, r := range reasons {
		out[i] = fmt.Sprintf("%s %d", r, counts[r])
	}
	return strings.Join(out, ", ")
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

// UnconfirmedAdmins reads AdminUnconfirmed from the identity census. No
// census, or a failed read, is Known false, never a zero count.
func (s *Service) UnconfirmedAdmins(ctx context.Context) AdminUnconfirmed {
	if s.admins == nil {
		return AdminUnconfirmed{}
	}
	counts, err := s.admins.AdminCounts(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("explore: identity census admin counts unread")
		return AdminUnconfirmed{}
	}
	return AdminUnconfirmed{Known: true, AdminCounts: counts}
}
