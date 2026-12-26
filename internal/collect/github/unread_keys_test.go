package github

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Every key this collector writes only when it read the value is one the
// asset change log treats as unknown when absent. A key missing from that list
// is logged as removed whenever a sync is cut short ("enabled → ∅"), which
// reads as the setting turned off.
func TestReadOnlyKeysAreUnknownWhenAbsentInTheChangeLog(t *testing.T) {
	for assetType, keys := range map[string][]string{
		"github_repo": {
			metaSecretScanning, metaSecretScanningPush, metaDependabotAlerts, metaHasSecurityPolicy,
			metaDeployKeysWrite, metaAllowForking, metaCodeSecurity,
			metaReviewMissing, metaReviewAdminsExempt, metaReviewStaleKept, metaForcePushAllowed,
			metaStatusChecksMissing, metaRulesetBypassPresent,
			metaRulesetCoverage, metaRulesetRuleTypes, metaRulesetBypassActors,
		},
		"github_app_installation": {metaThirdPartyHighRiskWrite, metaThirdPartyAllReposWrite, metaThirdPartySuspended},
	} {
		for _, k := range keys {
			require.Truef(t, asset.UnknownWhenAbsent(assetType, k), "%s %s is written only when read: add it to asset.unknownWhenAbsentKeys", assetType, k)
		}
	}
}
