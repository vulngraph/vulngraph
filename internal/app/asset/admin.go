package asset

// The admin signal CIEM stamps on AWS IAM roles and users (ciem.StampAdmin):
// whether the principal holds administrator authority, an Allow of every
// action on every resource that no permissions boundary or SCP narrows and no
// Deny on a privilege-relevant action (ciem.PrivilegeRelevantActions) takes
// away.
//
// admin_known is "true" only when that was decided from fully read evidence.
// It is "false", and is_admin absent, when the identity policies, the
// boundary or the organization's SCPs could not be read or evaluated well
// enough to tell: unknown is never written as "not admin". admin_denies lists
// the narrow Denies an admin holds (a region lock, a CloudTrail guardrail).
// admin_unless_scp is "true" beside admin_known "false" when the identity and
// boundary policies grant admin and only the organization's unread SCPs keep
// the verdict unknown: admin policies, admin unconfirmed, never admin.
const (
	MetaIsAdmin        = "is_admin"
	MetaAdminKnown     = "admin_known"
	MetaAdminDenies    = "admin_denies"
	MetaAdminUnlessSCP = "admin_unless_scp"
)

// AdminSignalApplies reports whether a is a principal the admin signal is
// stated for: an AWS IAM role or user.
func AdminSignalApplies(a Asset) bool {
	return a.Provider == ProviderAWS && (a.Type == "iam_role" || a.Type == "iam_user")
}

// AdminVerdict reads the admin signal stamped on a. known is false for an
// asset the signal does not apply to, for one never stamped and for one whose
// stamp says unknown; isAdmin is then false and means nothing.
func AdminVerdict(a Asset) (isAdmin, known bool) {
	if !AdminSignalApplies(a) || a.Metadata[MetaAdminKnown] != "true" {
		return false, false
	}
	return a.Metadata[MetaIsAdmin] == "true", true
}

// AdminUnlessSCP reports an AWS role or user whose admin signal is unknown
// only because its organization's SCPs were not read: its identity and
// boundary policies grant admin. It is never admin.
func AdminUnlessSCP(a Asset) bool {
	return AdminSignalApplies(a) && a.Metadata[MetaAdminKnown] != "true" && a.Metadata[MetaAdminUnlessSCP] == "true"
}
