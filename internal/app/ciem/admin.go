package ciem

import (
	"maps"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// AdminVerdict is whether an AWS IAM role or user holds administrator
// authority. IsAdmin means nothing unless Known. Denies names the narrow
// Denies an admin holds beside its grant, for the admin_denies note.
type AdminVerdict struct {
	IsAdmin bool
	Known   bool
	Denies  []string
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
func awsAdminVerdict(a asset.Asset, p Principal, organizationComplete bool) AdminVerdict {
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
		return AdminVerdict{}
	case !exact:
		return AdminVerdict{Known: true}
	case !organizationComplete:
		return AdminVerdict{}
	}
	return judgeDenies(perms, conditional)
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
