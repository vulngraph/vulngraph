package enrich

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// rootNoMFACheckID is internal/checks' aws-iam-root-no-mfa: the account root
// user without MFA, raised unless the credential report shows it has no
// password.
const rootNoMFACheckID = "aws-iam-root-no-mfa"

// Must-fix reasons for a root user signing in without MFA.
const (
	rootConsoleNoMFADetail = "the account root user signs in to the console with a password and no MFA: " +
		"one leaked or guessed password is a full-account takeover, whatever the graph says it reaches"
	rootConsoleUnknownNoMFADetail = "the account root user has no MFA and whether it has a console password was not read: " +
		"held at elevated until the credential report says it has none"
)

// rootConsoleFloor lifts a root-without-MFA finding to at least elevated. The
// graph gives a root user no reach or blast edges, so the general classifier
// read a full-account credential gated by one factor as routine. A class
// already at elevated or above stands.
func rootConsoleFloor(f finding.Finding, seed asset.Asset, class, reason string) (string, string) {
	if f.CheckID != rootNoMFACheckID || class == MustFix || class == MustFixElevated {
		return class, reason
	}
	if seed.Metadata["console_access"] == "true" {
		return MustFixElevated, rootConsoleNoMFADetail
	}
	return MustFixElevated, rootConsoleUnknownNoMFADetail
}
