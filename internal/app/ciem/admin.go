package ciem

import (
	"maps"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// AdminVerdict is whether an AWS IAM role or user holds unrestricted
// administrator authority. IsAdmin means nothing unless Known.
type AdminVerdict struct {
	IsAdmin bool
	Known   bool
}

// awsAdminVerdict decides the admin signal of an AWS role or user from the
// policies CIEM read for it (organization policies included) and the
// permissions it evaluated from them.
//
// Admin is exactly tierAdmin: an exact Allow of "*" on "*" that the boundary
// and SCPs leave whole and no explicit Deny narrows. Unknown is kept apart
// from "not admin":
//   - the identity policy set was not read, or holds an unread policy: a grant
//     nobody saw may be the admin one;
//   - an Allow of "*" on "*" survives only as an approximation (a Condition,
//     a NotAction or NotResource widened to "*", an unread boundary or SCP
//     that was not applied, a conditional Deny): it may be admin, and the
//     evaluation cannot say.
//
// A principal whose grants hold no "*" on "*" at all is not admin whatever
// its unread boundary or SCPs say, because those only ever narrow a grant.
func awsAdminVerdict(a asset.Asset, policies []Policy, perms []EffectivePermission, organizationComplete bool) AdminVerdict {
	if _, read := a.Metadata["policies"]; !read {
		return AdminVerdict{}
	}
	for _, p := range policies {
		if p.Incomplete && p.Type != PolicyBoundary && p.Type != PolicySCP && p.Type != PolicyTrust {
			return AdminVerdict{}
		}
	}
	if awsPrincipalTier(perms) == tierAdmin && organizationComplete {
		return AdminVerdict{IsAdmin: true, Known: true}
	}
	for _, p := range perms {
		if p.Effect == EffectAllow && p.Approximate && allowsEverything(p) {
			return AdminVerdict{}
		}
	}
	return AdminVerdict{Known: true}
}

// allowsEverything reports an Allow of every action on every resource.
func allowsEverything(p EffectivePermission) bool {
	return strings.TrimSpace(p.Action) == "*" && (p.Resource == "*" || p.Resource == "")
}

// StampAdmin writes each verdict onto the matching asset's metadata:
// admin_known always, is_admin only when known, so an unknown principal
// carries no is_admin a reader could take for "not admin". Assets without a
// verdict are left untouched.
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
		meta[asset.MetaAdminKnown] = "false"
		if v.Known {
			meta[asset.MetaAdminKnown] = "true"
			meta[asset.MetaIsAdmin] = "false"
			if v.IsAdmin {
				meta[asset.MetaIsAdmin] = "true"
			}
		}
		assets[i].Metadata = meta
	}
}
