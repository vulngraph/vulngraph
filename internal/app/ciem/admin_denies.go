package ciem

import (
	"slices"
	"strings"
)

// PrivilegeRelevantAction is one action pattern whose Deny bears on whether a
// principal holding an Allow of "*" on "*" is administrator.
type PrivilegeRelevantAction struct {
	Pattern string
	// RemovesAdmin: an unconditional Deny of the whole pattern on every
	// resource makes the principal known not admin. Without it such a Deny
	// leaves the verdict unknown: a principal denied sts:AssumeRole or
	// organizations:* still writes any IAM policy it likes, so the Deny does
	// not prove it short of admin, and neither does it leave it unrestricted.
	RemovesAdmin bool
}

// PrivilegeRelevantActions are the action patterns whose Deny takes, or may
// take, administrator authority away from a principal that holds an Allow of
// "*" on "*".
//
// A Deny counts when it covers a pattern whole, alone or together with the
// principal's other Denies of the same standing: a Deny of iam:* or
// iam:PassRole does, and so do Denies of iam:PutRolePolicy, iam:PutUserPolicy
// and iam:PutGroupPolicy together (iam:Put*Policy); a Deny of
// organizations:LeaveOrganization or iam:CreateServiceLinkedRole does not,
// since the rest of the pattern stays granted.
//
//   - Only a Deny of "*", unconditional and on every resource, removes every
//     admin path and makes the principal known not admin.
//   - A Deny of iam:*, of one IAM write or iam:PassRole, of sts:AssumeRole or
//     organizations:*, or of any pattern here but Condition-gated or limited
//     to some resources, leaves it unknown: the rest of "*" keeps other
//     routes (a PassRole denied leaves policy writes; iam:* denied leaves
//     sts:AssumeRole into an admin role), so no such Deny proves it short of
//     admin.
//   - A Deny that covers none of them (a region lock that exempts IAM, STS and
//     Organizations, a guardrail on CloudTrail or on one service) leaves the
//     principal admin, and the Deny is noted on it as admin_denies.
var PrivilegeRelevantActions = []PrivilegeRelevantAction{
	{"*", true}, {"iam:*", false},
	{"iam:Create*", false}, {"iam:Put*Policy", false}, {"iam:Attach*Policy", false},
	{"iam:PassRole", false}, {"iam:UpdateAssumeRolePolicy", false},
	{"sts:AssumeRole", false}, {"organizations:*", false},
}

// patternMembers are the concrete actions of the privilege-relevant patterns
// whose action set is small and closed, so Denies naming each member cover the
// pattern together. A pattern not listed is covered only by a Deny that covers
// it on its own.
var patternMembers = map[string][]string{
	"iam:put*policy":    {"iam:putrolepolicy", "iam:putuserpolicy", "iam:putgrouppolicy"},
	"iam:attach*policy": {"iam:attachrolepolicy", "iam:attachuserpolicy", "iam:attachgrouppolicy"},
}

// judgeDenies decides an exact Allow of "*" on "*" against the principal's
// Denies: unconditional ones from perms and the Condition-gated ones the
// evaluator handed over.
func judgeDenies(perms []EffectivePermission, conditional []actionResource) AdminVerdict {
	var definite, doubtful []actionResource
	var notes []string
	for _, perm := range perms {
		if perm.Effect != EffectDeny {
			continue
		}
		d := actionResource{action: perm.Action, resource: perm.Resource, notActions: perm.NotActions, notResources: perm.NotResources}
		if denyCoversEveryResource(d) {
			// "Deny every action but these" on every resource is an allow-list:
			// it caps the principal to its exceptions. Exceptions that keep a
			// privilege-relevant action (Deny NotAction iam:* leaves every IAM
			// write) leave a route to admin, so the verdict is unknown; any
			// other allow-list makes the principal known not admin.
			if len(d.notActions) > 0 && !slices.ContainsFunc(d.notActions, func(ex string) bool { return onlyStars(strings.TrimSpace(ex)) }) {
				if exceptionsKeepAdminRoute(d.notActions) {
					return AdminVerdict{}
				}
				return AdminVerdict{Known: true}
			}
			definite = append(definite, d)
		} else {
			doubtful = append(doubtful, d)
		}
		notes = append(notes, denyNote(d, false))
	}
	for _, d := range conditional {
		doubtful = append(doubtful, d)
		notes = append(notes, denyNote(d, true))
	}
	for _, p := range PrivilegeRelevantActions {
		if p.RemovesAdmin && denySetCovers(definite, p.Pattern) {
			return AdminVerdict{Known: true}
		}
	}
	every := append(slices.Clone(definite), doubtful...)
	for _, p := range PrivilegeRelevantActions {
		if denySetCovers(every, p.Pattern) {
			return AdminVerdict{}
		}
	}
	slices.Sort(notes)
	return AdminVerdict{IsAdmin: true, Known: true, Denies: slices.Compact(notes)}
}

// exceptionsKeepAdminRoute reports whether the exceptions of an allow-list
// Deny keep an action some privilege-relevant pattern names.
func exceptionsKeepAdminRoute(exceptions []string) bool {
	return slices.ContainsFunc(exceptions, func(ex string) bool {
		return slices.ContainsFunc(PrivilegeRelevantActions[1:], func(p PrivilegeRelevantAction) bool {
			return patternsIntersect(strings.TrimSpace(ex), p.Pattern, false)
		})
	})
}

// denyBearsOnAdmin reports whether denies, together, cover any
// PrivilegeRelevantActions pattern.
func denyBearsOnAdmin(denies []actionResource) bool {
	return slices.ContainsFunc(PrivilegeRelevantActions, func(p PrivilegeRelevantAction) bool { return denySetCovers(denies, p.Pattern) })
}

// denySetCovers reports whether denies cover an action pattern whole: one
// Deny alone, or, for a pattern in patternMembers, a Deny for each member.
func denySetCovers(denies []actionResource, pattern string) bool {
	p := strings.ToLower(pattern)
	if slices.ContainsFunc(denies, func(d actionResource) bool { return denyCovers(d, p) }) {
		return true
	}
	members, ok := patternMembers[p]
	if !ok {
		return false
	}
	for _, m := range members {
		if !slices.ContainsFunc(denies, func(d actionResource) bool { return denyCovers(d, m) }) {
			return false
		}
	}
	return true
}

// denyCovers reports whether one Deny covers a lower-case action pattern
// whole. A NotAction Deny ("every action but these") covers a pattern none of
// its exceptions overlaps, and never "*".
func denyCovers(d actionResource, p string) bool {
	if len(d.notActions) > 0 {
		return p != "*" && !slices.ContainsFunc(d.notActions, func(ex string) bool { return patternsIntersect(strings.TrimSpace(ex), p, false) })
	}
	return patternCoversPattern(strings.ToLower(strings.TrimSpace(d.action)), p)
}

// denyCoversEveryResource reports a Deny on "*". A NotResource Deny ("every
// resource but these") is limited by its exceptions: whether it takes admin
// away depends on what they are, so it is not one.
func denyCoversEveryResource(d actionResource) bool {
	return len(d.notResources) == 0 && d.resource != "" && onlyStars(d.resource)
}

// denyNote names one Deny for admin_denies.
func denyNote(d actionResource, conditional bool) string {
	note := d.action
	if len(d.notActions) > 0 {
		note = "all but " + strings.Join(d.notActions, "|")
	}
	if len(d.notResources) > 0 {
		note += " outside " + strings.Join(d.notResources, "|")
	} else if !onlyStars(d.resource) {
		note += " on " + d.resource
	}
	if conditional {
		note += " (conditional)"
	}
	return note
}

// nearEverything reports an Allow that is not literally "*" on "*" but
// matches every action on every resource as far as a probe can tell ("*:*",
// "arn:*"): it may be admin, and the exact evaluation cannot say.
func nearEverything(p EffectivePermission) bool {
	if p.Effect != EffectAllow || allowsEverything(p) {
		return false
	}
	action := strings.TrimSpace(p.Action)
	everyAction := WildcardMatch(action, "iam:PutRolePolicy") && WildcardMatch(action, "s3:GetObject") && WildcardMatch(action, "organizations:ListAccounts")
	everyResource := p.Resource == "" || wildcardMatchDP(p.Resource, "arn:aws:iam::111122223333:role/r") && wildcardMatchDP(p.Resource, "arn:aws:s3:::bucket/key")
	return everyAction && everyResource
}

// allowsEverything reports an Allow of every action on every resource.
func allowsEverything(p EffectivePermission) bool {
	return strings.TrimSpace(p.Action) == "*" && (p.Resource == "*" || p.Resource == "")
}
