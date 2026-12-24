package ciem

import (
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// PrivilegeRelevantActions are the actions whose Deny takes administrator
// authority away from a principal that holds an Allow of "*" on "*": with
// them it can do anything, or grant itself or a role it controls anything
// (create or rewrite a policy, attach one, pass or assume a role, rewrite a
// trust policy, or act on the organization). A Deny counts when it covers one
// of these patterns whole: a Deny of iam:* or iam:PassRole does, a Deny of
// organizations:LeaveOrganization or iam:CreateServiceLinkedRole does not, since
// the rest of the pattern stays granted. A Deny that covers none of them (a
// region lock that exempts IAM, STS and Organizations, a guardrail on
// CloudTrail or on one service) leaves the principal admin, and the Deny is
// noted on it as admin_denies.
var PrivilegeRelevantActions = []string{
	"*", "iam:*", "iam:Create*", "iam:Put*Policy", "iam:Attach*Policy",
	"iam:PassRole", "iam:UpdateAssumeRolePolicy", "sts:AssumeRole", "organizations:*",
}

// AdminVerdict is whether an AWS IAM role or user holds administrator
// authority. IsAdmin means nothing unless Known. Denies names the narrow
// Denies an admin holds beside its grant, for the admin_denies note.
type AdminVerdict struct {
	IsAdmin bool
	Known   bool
	Denies  []string
}

// awsAdminVerdict decides the admin signal of an AWS role or user from its
// policies, organization policies included.
//
// Admin is an exact Allow of "*" on "*" left whole by the permissions boundary
// and the SCPs, with no Deny (identity, boundary or SCP) on a
// PrivilegeRelevantActions action. Unknown is kept apart from "not admin":
//   - the identity policy set was not read, or holds an unread policy: a grant
//     nobody saw may be the admin one;
//   - an Allow of "*" on "*" survives only as an approximation (a Condition,
//     a NotAction or NotResource widened to "*", an unread boundary or SCP
//     that was not applied);
//   - a privilege-relevant Deny is Condition-gated, or limited to some
//     resources: whether it takes admin away depends on what it matches.
//
// A principal whose grants hold no "*" on "*" at all is known not admin even
// when its boundary or SCPs were not read, because those only ever narrow a
// grant. An unconditional privilege-relevant Deny on every resource makes it
// known not admin too.
func awsAdminVerdict(a asset.Asset, p Principal, organizationComplete bool) AdminVerdict {
	if _, read := a.Metadata["policies"]; !read {
		return AdminVerdict{}
	}
	for _, pol := range p.Policies {
		if pol.Incomplete && pol.Type != PolicyBoundary && pol.Type != PolicySCP && pol.Type != PolicyTrust {
			return AdminVerdict{}
		}
	}
	var conditional []actionResource
	perms, err := evaluatePermissions(p, &conditional)
	if err != nil {
		return AdminVerdict{}
	}
	exact, approximate := false, false
	for _, perm := range perms {
		if perm.Effect == EffectAllow && allowsEverything(perm) {
			exact = exact || !perm.Approximate
			approximate = approximate || perm.Approximate
		}
	}
	switch {
	case !exact && approximate:
		return AdminVerdict{}
	case !exact:
		return AdminVerdict{Known: true}
	case !organizationComplete:
		return AdminVerdict{}
	}

	undecided := false
	var notes []string
	for _, perm := range perms {
		if perm.Effect != EffectDeny {
			continue
		}
		d := actionResource{action: perm.Action, resource: perm.Resource, notActions: perm.NotActions, notResources: perm.NotResources}
		switch {
		case !denyIsPrivilegeRelevant(d):
			notes = append(notes, denyNote(d, false))
		case denyCoversEveryResource(d):
			return AdminVerdict{Known: true}
		default:
			undecided = true
		}
	}
	for _, d := range conditional {
		if denyIsPrivilegeRelevant(d) {
			undecided = true
			continue
		}
		notes = append(notes, denyNote(d, true))
	}
	if undecided {
		return AdminVerdict{}
	}
	slices.Sort(notes)
	return AdminVerdict{IsAdmin: true, Known: true, Denies: slices.Compact(notes)}
}

// allowsEverything reports an Allow of every action on every resource.
func allowsEverything(p EffectivePermission) bool {
	return strings.TrimSpace(p.Action) == "*" && (p.Resource == "*" || p.Resource == "")
}

// denyIsPrivilegeRelevant reports whether a Deny covers a
// PrivilegeRelevantActions pattern whole. A NotAction Deny ("every action but
// these") covers a pattern none of its exceptions overlaps, and never "*".
func denyIsPrivilegeRelevant(d actionResource) bool {
	for _, pattern := range PrivilegeRelevantActions {
		p := strings.ToLower(pattern)
		if len(d.notActions) > 0 {
			if p != "*" && !slices.ContainsFunc(d.notActions, func(ex string) bool { return patternsIntersect(strings.TrimSpace(ex), p, false) }) {
				return true
			}
			continue
		}
		if patternCoversPattern(strings.ToLower(strings.TrimSpace(d.action)), p) {
			return true
		}
	}
	return false
}

// denyCoversEveryResource reports a Deny on "*", or on everything but a
// NotResource exception list.
func denyCoversEveryResource(d actionResource) bool {
	return len(d.notResources) > 0 || d.resource == "*" || d.resource == ""
}

// denyNote names one Deny for admin_denies.
func denyNote(d actionResource, conditional bool) string {
	note := d.action
	if len(d.notActions) > 0 {
		note = "all but " + strings.Join(d.notActions, "|")
	}
	if conditional {
		note += " (conditional)"
	}
	return note
}

// StampAdmin writes each verdict onto the matching asset's metadata:
// admin_known always, is_admin only when known, so an unknown principal
// carries no is_admin a reader could take for "not admin", and admin_denies
// only on an admin that holds narrow Denies. Assets without a verdict are
// left untouched.
func StampAdmin(assets []asset.Asset, verdicts map[string]AdminVerdict) {
	for i := range assets {
		v, ok := verdicts[assets[i].ID]
		if !ok {
			continue
		}
		// A copy: the caller's map may be shared with the collected result.
		meta := maps.Clone(assets[i].Metadata)
		if meta == nil {
			meta = map[string]string{}
		}
		delete(meta, asset.MetaIsAdmin)
		delete(meta, asset.MetaAdminDenies)
		meta[asset.MetaAdminKnown] = "false"
		if v.Known {
			meta[asset.MetaAdminKnown] = "true"
			meta[asset.MetaIsAdmin] = "false"
			if v.IsAdmin {
				meta[asset.MetaIsAdmin] = "true"
				if len(v.Denies) > 0 {
					meta[asset.MetaAdminDenies] = strings.Join(v.Denies, ", ")
				}
			}
		}
		assets[i].Metadata = meta
	}
}
