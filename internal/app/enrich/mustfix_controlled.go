package enrich

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// isControlled reports whether a privilege-escalation finding's principal is gated
// by a real, POSITIVELY OBSERVED compensating control. Metadata from
// collect/aws/iam.go. Only meaningful for privesc findings; this is the
// "years-old privesc behind SSO isn't urgent" signal.
//
// Both branches obey one rule — absence of evidence never demotes. For an
// iam_role that means "only an AWS service can assume this role" is not a
// compensating control: it is the definition of a workload role rather than a
// gate on it. classifyRoleTrust (sources_identity.go) owns that judgement and is shared with
// the IdentityHygiene score source, so the class and the band cannot disagree.
func isControlled(ctx context.Context, a asset.Asset, f finding.Finding, sso SSOResolver) bool {
	if !isPrivesc(f) {
		return false
	}
	if a.Type == "iam_role" {
		ctrl, _ := classifyRoleTrust(ctx, a, sso)
		return ctrl.demotes()
	}
	// iam_user: no trust policy exists, so demote only on a positively-present
	// control — an inactive user, or an MFA-gated console-only user with no
	// standalone access key to bypass it. Absence of evidence never demotes.
	// active_key_count must be PRESENT and "0": the collector omits it when
	// ListAccessKeys fails, and an unread key count is not a keyless user.
	if a.Type == "iam_user" {
		if a.Metadata["inactive"] == "true" {
			return true
		}
		if a.Metadata["mfa_enabled"] == "true" && a.Metadata["active_key_count"] == "0" {
			return true
		}
	}
	return false
}
