package ciem

import (
	"maps"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// AdminVerdict is whether an AWS IAM role or user holds administrator
// authority. IsAdmin means nothing unless Known. Denies names the narrow
// Denies an admin holds beside its grant, for the admin_denies note.
// UnlessSCP is set only beside Known false: the identity and boundary
// policies (and every SCP that was read) make the principal admin, and only
// the SCPs that were not read keep the verdict unknown. It is never admin.
// Grant is set only beside Known false: the principal's own policies hold an
// Allow as wide as every action on every resource, exact or approximate, so it
// is an unconfirmed admin (UnlessSCP, or a grant a Condition, a boundary, an
// SCP or a Deny may still narrow), not merely a principal nobody could read.
type AdminVerdict struct {
	IsAdmin   bool
	Known     bool
	Denies    []string
	UnlessSCP bool
	Grant     bool
}

// awsAdminVerdict decides the admin signal of an AWS role or user from its
// policies: its own, its groups' for a user, its boundary and its
// organization's SCPs.
//
// Admin is an exact Allow of "*" on "*" left whole by the permissions boundary
// and the SCPs, with no Deny that takes it away (judgeDenies,
// PrivilegeRelevantActions). Unknown is kept apart from "not admin":
//   - the identity policy set was not read, or holds an unread policy, or a
//     user's group memberships and group policies were not read: a grant or
//     Deny nobody saw may decide it;
//   - an Allow of "*" on "*" survives only as an approximation (a Condition,
//     a NotAction or NotResource widened to "*", an unread boundary or SCP
//     that was not applied), or a grant nearly as wide ("*:*", "arn:*");
//   - the SCPs were not read;
//   - a privilege-relevant Deny is Condition-gated, limited to some
//     resources, or one that does not by itself remove admin.
//
// A principal whose grants hold nothing as wide as "*" on "*" is known not
// admin even when its boundary or SCPs were not read, because those only
// ever narrow a grant.
//
// An unknown verdict with the SCPs not fully read is decided again without the
// unread-SCP marker (withoutUnreadSCPs): admin there sets UnlessSCP, so a
// member account whose SCPs this connector cannot read still shows which
// principals hold admin policies, unconfirmed.
func awsAdminVerdict(a asset.Asset, p Principal, organizationComplete bool) AdminVerdict {
	v := awsAdminVerdictOf(a, p, organizationComplete)
	if v.Known || organizationComplete {
		return v
	}
	if bare, ok := withoutUnreadSCPs(p); ok {
		if w := awsAdminVerdictOf(a, bare, true); w.Known && w.IsAdmin {
			v.UnlessSCP = true
		}
	}
	return v
}

// selfWriteActions are the policy writes a role or user can turn on itself to
// grant itself anything.
var selfWriteActions = map[string][]string{
	"iam_role": {"iam:AttachRolePolicy", "iam:PutRolePolicy"},
	"iam_user": {"iam:AttachUserPolicy", "iam:PutUserPolicy"},
}

// grantsItself reports whether perms let principal a write a policy onto
// itself (an Allow that covers its own ARN, which no Deny takes back there):
// it can grant itself AdministratorAccess, so it is never known not admin.
func grantsItself(a asset.Asset, perms []EffectivePermission) bool {
	for _, action := range selfWriteActions[a.Type] {
		if allowedOnResource(perms, action, a.ID) {
			return true
		}
	}
	return false
}

// withoutUnreadSCPs is p without the marker an unread SCP set leaves
// (awsOrganizationPolicies). Every SCP level that was read stays, so its
// Denies and its allow-list still apply. ok is false when there is no marker
// to drop.
func withoutUnreadSCPs(p Principal) (Principal, bool) {
	out := p
	out.Policies = make([]Policy, 0, len(p.Policies))
	dropped := false
	for _, pol := range p.Policies {
		if pol.Type == PolicySCP && pol.Incomplete && pol.SCPLevel == nil && pol.Document == "" {
			dropped = true
			continue
		}
		out.Policies = append(out.Policies, pol)
	}
	return out, dropped
}

func awsAdminVerdictOf(a asset.Asset, p Principal, organizationComplete bool) AdminVerdict {
	// An empty value is no observation either: the collector writes "[]"
	// for a principal it read and found holding no policy.
	if a.Metadata["policies"] == "" {
		return AdminVerdict{}
	}
	// A user whose groups were not read carries an unread identity policy
	// (userGroupPolicies), which this loop reads as unknown.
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
	exact, doubtful := false, false
	for _, perm := range perms {
		switch {
		case perm.Effect == EffectAllow && allowsEverything(perm):
			exact = exact || !perm.Approximate
			doubtful = doubtful || perm.Approximate
		case nearEverything(perm):
			doubtful = true
		}
	}
	switch {
	case !exact && doubtful:
		return AdminVerdict{Grant: true}
	case !exact && grantsItself(a, perms):
		// iam:* (or a policy write on itself) is admin-equivalent: the
		// principal can attach AdministratorAccess to itself, a proven
		// self-attach escalation. Unknown with an admin-wide grant, as the
		// same cap written as a "Deny every action but iam:*" reads.
		return AdminVerdict{Grant: true}
	case !exact:
		return AdminVerdict{Known: true}
	}
	v := judgeDenies(perms, conditional)
	switch {
	case v.Known && !v.IsAdmin:
		return v // a Deny takes admin away; unread SCPs only narrow further
	case !organizationComplete:
		return AdminVerdict{Grant: true}
	}
	v.Grant = !v.Known
	return v
}

// StampAdmin writes each verdict onto the matching asset's metadata:
// admin_known always, is_admin only when known, so an unknown principal
// carries no is_admin a reader could take for "not admin", admin_denies
// only on an admin that holds narrow Denies, admin_unless_scp "true" only
// on an unknown principal that only its unread SCPs keep from admin, and
// admin_grant "true" only on an unknown principal whose own policies hold an
// admin-wide grant. Assets without a verdict are left untouched.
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
		delete(meta, asset.MetaAdminUnlessSCP)
		delete(meta, asset.MetaAdminGrant)
		meta[asset.MetaAdminKnown] = "false"
		if !v.Known && v.UnlessSCP {
			meta[asset.MetaAdminUnlessSCP] = "true"
		}
		if !v.Known && (v.Grant || v.UnlessSCP) {
			meta[asset.MetaAdminGrant] = "true"
		}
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
