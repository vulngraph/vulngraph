package identity

import (
	"fmt"
	"sort"
	"strings"
)

// AdminSignal is the admin evidence one AWS IAM role or user row carries:
// CIEM's verdict (ciem.StampAdmin) and the stamps beside an unknown one. The
// collector's own "admin" hint is not read: the census counts by CIEM's
// stamps alone, as asset and graph reads do.
type AdminSignal struct {
	// Stamped is whether CIEM wrote admin_known at all; Known is its value.
	Stamped bool
	Known   bool
	// IsAdmin is CIEM's verdict, meaningful only when Known.
	IsAdmin bool
	// TierSource is privilege_tier_source, which names why a tier (and so the
	// admin verdict) could not be stated.
	TierSource string
	// UnlessSCP and AdminGrant are CIEM's admin_unless_scp and admin_grant
	// stamps beside an unknown verdict: only unread SCPs keep the principal
	// from admin, and its own policies hold an admin-wide grant. The census
	// reads these, the same stamps asset and graph reads show, so the counts
	// agree everywhere.
	UnlessSCP  bool
	AdminGrant bool
}

// Why an admin grant is left unconfirmed.
const (
	// AdminReasonSCPsUnread: the principal's own policies grant admin, but the
	// organization's SCPs that may cap them were not read.
	AdminReasonSCPsUnread = "scps_unread"
	// AdminReasonGrantUnresolved: SCPs are not the gap, but the grant survives
	// only as an approximation (a Condition, a NotAction, a near-wildcard) or a
	// Condition-gated Deny may remove it.
	AdminReasonGrantUnresolved = "grant_unresolved"
)

// Why a principal with no admin grant seen still has an unknown admin status.
const (
	// AdminUnknownPoliciesUnread: its permission set was not (fully) read, so
	// an admin grant may sit in the part nobody saw.
	AdminUnknownPoliciesUnread = "policies_unread"
	// AdminUnknownUnevaluable: its policies were read but a policy could not
	// be parsed or evaluated, or the verdict is unknown for a reason the row
	// does not name.
	AdminUnknownUnevaluable = "unevaluable"
	// AdminUnknownNotEvaluated: CIEM has not stamped a verdict on the row yet.
	AdminUnknownNotEvaluated = "not_evaluated"
	// AdminUnknownUnlisted: a role whose account's newest complete role
	// listing no longer returned it (Role.Unlisted), so its stored policies
	// describe a role that is very likely gone; whatever else is unknown about
	// it, that is the reason to read first.
	AdminUnknownUnlisted = "absent_from_listing"
)

// The privilege_tier_source values the identity domain reads; they mirror
// ciem.TierSource*, and the identity domain does not import CIEM.
const (
	tierSourceOrgPolicyUnread   = "organization_policy_unread"
	tierSourceNoPermData        = "no_permission_data"
	tierSourcePolicyUnevaluable = "policy_unevaluable"
)

// maxAdminPrincipals bounds the unconfirmed list. Principals keeps the first
// ones in a stable order and PrincipalsTruncated says when more exist.
const maxAdminPrincipals = 50

// adminRemedy is what reads the missing evidence: the AWS collector's SCP walk
// (collectSCPs) needs Organizations read on the management account or a
// delegated administrator.
const adminRemedy = "connect the AWS Organizations management account (or a delegated administrator) with " +
	"organizations:ListRoots, ListParents, ListPoliciesForTarget and DescribePolicy, so the SCPs over these principals are read"

// Admins is the admin census of AWS IAM roles and users. A grant CIEM could not
// confirm is counted in Unconfirmed, never folded into Confirmed or into "not
// admin": an unconfirmed admin is the most privileged credential nobody has
// checked.
type Admins struct {
	// Confirmed is principals CIEM decided are admin from fully read evidence.
	Confirmed int `json:"confirmed"`
	// Unconfirmed is principals whose policies grant admin but whose verdict is
	// unknown. UnconfirmedByReason partitions it by AdminReason*.
	Unconfirmed         int            `json:"unconfirmed"`
	UnconfirmedByReason map[string]int `json:"unconfirmed_by_reason"`
	// Summary is the one-line statement of Unconfirmed, "" when it is zero.
	Summary string `json:"summary,omitempty"`
	// UnknownReason says what evidence is missing, Remedy how to read it; both
	// are "" when nothing is unconfirmed.
	UnknownReason string `json:"unknown_reason,omitempty"`
	Remedy        string `json:"remedy,omitempty"`
	// Principals is the unconfirmed principals, SCP-gated first, then by
	// account and name, at most maxAdminPrincipals of them.
	Principals          []AdminPrincipal `json:"principals"`
	PrincipalsTruncated bool             `json:"principals_truncated"`
	// Unknown is principals with no admin grant seen whose admin status is
	// still unknown (unknownReason); UnknownByReason partitions it by
	// AdminUnknown*. Zero confirmed and zero unconfirmed with a nonzero
	// Unknown is "not established", never "no admins".
	Unknown         int            `json:"unknown"`
	UnknownByReason map[string]int `json:"unknown_by_reason"`
}

// AdminPrincipal is one principal holding an unconfirmed admin grant.
type AdminPrincipal struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	AccountID string `json:"account_id"`
	Reason    string `json:"reason"`
}

// unconfirmedReason is why a's admin grant is unconfirmed, or "" when it is
// confirmed either way or no grant was stamped. It reads CIEM's stamps alone,
// the one definition asset and graph reads show: admin_unless_scp is SCPs
// unread, and any other admin-wide grant CIEM left unknown (admin_grant) is
// unresolved, whatever else is unread beside it. A principal CIEM has not
// stamped, or whose own policies hold no admin-wide grant, is unknown, not an
// unconfirmed admin (unknownReason).
func unconfirmedReason(a AdminSignal) string {
	switch {
	case a.Known:
		return ""
	case a.Stamped && a.UnlessSCP:
		return AdminReasonSCPsUnread
	case a.Stamped && a.AdminGrant:
		return AdminReasonGrantUnresolved
	}
	return ""
}

// unknownReason is why a principal with no admin grant seen has an unknown
// admin status, or "" when its status is known or a grant was seen (which
// unconfirmedReason covers). The mapping from the row:
//   - privilege_tier_source no_permission_data → policies_unread
//   - privilege_tier_source policy_unevaluable → unevaluable
//   - no admin_known stamp and no tier source → not_evaluated (whatever the
//     collector's hint says: the census reads only CIEM's stamps)
//   - organization_policy_unread, stamped with no admin-wide grant →
//     policies_unread
//   - admin_known=false for any other reason → unevaluable
//   - organization_policy_unread with no admin_known stamp → not_evaluated
//
// A principal CIEM stamped with an admin-wide grant (admin_grant,
// admin_unless_scp) is an unconfirmed admin, which unconfirmedReason covers.
func unknownReason(a AdminSignal) string {
	switch {
	case a.Known || a.Stamped && (a.AdminGrant || a.UnlessSCP):
		return ""
	case a.TierSource == tierSourceNoPermData:
		return AdminUnknownPoliciesUnread
	case a.TierSource == tierSourcePolicyUnevaluable:
		return AdminUnknownUnevaluable
	case !a.Stamped && a.TierSource == "":
		return AdminUnknownNotEvaluated
	case a.TierSource == tierSourceOrgPolicyUnread && !a.Stamped:
		return AdminUnknownNotEvaluated
	case a.TierSource == tierSourceOrgPolicyUnread:
		// CIEM grades every principal of an account whose SCPs are unread under
		// this source; with no admin-wide grant stamped, what kept its verdict
		// unknown is its own permission set, not fully read.
		return AdminUnknownPoliciesUnread
	case a.Stamped:
		return AdminUnknownUnevaluable
	}
	return ""
}

// buildAdmins assembles the admin census over the role and user rows.
func buildAdmins(principals []Principal, roles []Role) Admins {
	out := Admins{UnconfirmedByReason: map[string]int{}, UnknownByReason: map[string]int{}, Principals: []AdminPrincipal{}}
	var unconfirmed []AdminPrincipal
	add := func(id, name, typ, acct string, s AdminSignal, unlisted bool) {
		if s.Known && s.IsAdmin {
			out.Confirmed++
			return
		}
		if r := unconfirmedReason(s); r != "" {
			out.UnconfirmedByReason[r]++
			unconfirmed = append(unconfirmed, AdminPrincipal{ID: id, Name: name, Type: typ, AccountID: acct, Reason: r})
			return
		}
		r := unknownReason(s)
		if r != "" && unlisted {
			// Not "not evaluated yet": no complete listing returns it any more.
			r = AdminUnknownUnlisted
		}
		if r != "" {
			out.UnknownByReason[r]++
			out.Unknown++
		}
	}
	for _, r := range roles {
		add(r.ID, r.Name, "iam_role", r.AccountID, r.Admin, r.Unlisted)
	}
	for _, p := range principals {
		// An account root holds every permission by being root, not by an IAM
		// grant: it has no policies to read and is counted as its own class.
		if IsRootPrincipal(p.ID, p.Name) {
			continue
		}
		add(p.ID, p.Name, "iam_user", p.AccountID, p.Admin, false)
	}
	out.Unconfirmed = len(unconfirmed)
	if out.Unconfirmed == 0 {
		out.Summary, out.UnknownReason = unknownWords(out.UnknownByReason)
		return out
	}
	rank := map[string]int{AdminReasonSCPsUnread: 0, AdminReasonGrantUnresolved: 1}
	sort.Slice(unconfirmed, func(i, j int) bool {
		a, b := unconfirmed[i], unconfirmed[j]
		if rank[a.Reason] != rank[b.Reason] {
			return rank[a.Reason] < rank[b.Reason]
		}
		if a.AccountID != b.AccountID {
			return a.AccountID < b.AccountID
		}
		return a.ID < b.ID
	})
	if len(unconfirmed) > maxAdminPrincipals {
		unconfirmed = unconfirmed[:maxAdminPrincipals]
		out.PrincipalsTruncated = true
	}
	out.Principals = unconfirmed
	out.Summary, out.UnknownReason = adminWords(out.UnconfirmedByReason)
	if us, ur := unknownWords(out.UnknownByReason); us != "" {
		out.Summary += "; " + us
		out.UnknownReason += "; " + ur
	}
	if out.UnconfirmedByReason[AdminReasonSCPsUnread] > 0 {
		out.Remedy = adminRemedy
	}
	return out
}

// adminWords states the unconfirmed population and what is missing for each
// reason, SCPs first.
func adminWords(by map[string]int) (summary, reason string) {
	var parts, reasons []string
	if n := by[AdminReasonSCPsUnread]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s: admin-wide grant, unconfirmed: SCPs unread", n, principalsNoun(n)))
		reasons = append(reasons, "their own policies grant admin-wide access, and only the organization's SCPs, which were not read, may cap them")
	}
	if n := by[AdminReasonGrantUnresolved]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s: approximate admin-wide grant, unconfirmed", n, principalsNoun(n)))
		reasons = append(reasons, "the grant survives only as an approximation (a Condition, NotAction or near-wildcard) or a conditional Deny may remove it, whether or not the SCPs were read")
	}
	return strings.Join(parts, "; "), strings.Join(reasons, "; ")
}

// unknownWords states the principals whose admin status is unknown although
// no grant was seen, so a census with none confirmed never reads as no admins.
func unknownWords(by map[string]int) (summary, reason string) {
	var parts, reasons []string
	if n := by[AdminUnknownPoliciesUnread]; n > 0 {
		parts = append(parts, fmt.Sprintf("admin status unknown for %d %s: policies unread", n, principalsWord(n)))
		reasons = append(reasons, "their permission sets were not fully read, so an admin grant may be in the unread part")
	}
	if n := by[AdminUnknownUnevaluable]; n > 0 {
		parts = append(parts, fmt.Sprintf("admin status unknown for %d %s: policies could not be evaluated", n, principalsWord(n)))
		reasons = append(reasons, "a policy in their permission sets could not be parsed or evaluated")
	}
	if n := by[AdminUnknownNotEvaluated]; n > 0 {
		parts = append(parts, fmt.Sprintf("admin status unknown for %d %s: not evaluated yet", n, principalsWord(n)))
		reasons = append(reasons, "the privilege analysis has not run over them since they were collected")
	}
	if n := by[AdminUnknownUnlisted]; n > 0 {
		parts = append(parts, fmt.Sprintf("admin status unknown for %d %s: absent from the latest complete role listing", n, principalsWord(n)))
		reasons = append(reasons, "their account's newest complete role listing no longer returned them, so they are very likely deleted and await retirement")
	}
	return strings.Join(parts, "; "), strings.Join(reasons, "; ")
}

func principalsWord(n int) string {
	if n == 1 {
		return "principal"
	}
	return "principals"
}

func principalsNoun(n int) string {
	if n == 1 {
		return "principal"
	}
	return "principals"
}
