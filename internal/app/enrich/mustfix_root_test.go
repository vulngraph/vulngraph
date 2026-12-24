package enrich

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The account root with a console password and no MFA was critical at score
// 52 and classed routine: the graph gives a root user no reach or blast, so
// the general classifier found no urgency evidence. It is at least elevated,
// and an unread password status says so rather than reading as safe. Any other
// check on the same user is untouched.
func TestAssessMustFix_RootConsoleWithoutMFAIsAtLeastElevated(t *testing.T) {
	now := time.Now()
	root := func(console string) asset.Asset {
		return asset.Asset{ID: "arn:aws:iam::111111111111:root", Type: "iam_user", Provider: asset.ProviderAWS, LastSeen: now,
			Metadata: map[string]string{"root": "true", "mfa_enabled": "false", "console_access": console}}
	}
	f := func(check string) finding.Finding {
		return finding.Finding{ID: "f", Source: "cspm", CheckID: check, ResourceID: "arn:aws:iam::111111111111:root", ResourceType: "iam_user"}
	}

	class, reason := assessMustFix(t.Context(), f(rootNoMFACheckID), root("true"), nil, nil, nil, nil, nil, now)
	require.Equal(t, MustFixElevated, class)
	require.Equal(t, rootConsoleNoMFADetail, reason)

	class, reason = assessMustFix(t.Context(), f(rootNoMFACheckID), root(""), nil, nil, nil, nil, nil, now)
	require.Equal(t, MustFixElevated, class)
	require.Equal(t, rootConsoleUnknownNoMFADetail, reason)

	class, _ = assessMustFix(t.Context(), f("aws-iam-root-recently-used"), root("true"), nil, nil, nil, nil, nil, now)
	require.Equal(t, MustFixRoutine, class, "only the no-MFA check is floored")
}
