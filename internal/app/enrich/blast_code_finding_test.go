package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The live shape: a k8s-privileged-container IaC finding scored 62 (High)
// from base severity 40 + "blast radius at least 67 ... +20": the 67 were its
// repository's workflows, App token scopes and one OIDC role, beside a signal
// floor line saying "iac findings are scored by severity, not graph context".
// A finding declared in code scores no blast radius, and says why; a cloud
// finding on the same counter still scores its reach.
func TestBlastRadius_CodeFindingsScoreNoCIGraph(t *testing.T) {
	source := BlastRadius{Counter: fakeCounter{count: 67}, Sweep: coveredSweep{}}
	for _, src := range []string{"iac", "ghas_code_scanning"} {
		t.Run(src, func(t *testing.T) {
			f := finding.Finding{Source: src, ResourceType: "github_repo", ResourceID: "example-org/repo", Severity: finding.SeverityCritical}
			factor, applied, err := source.Evaluate(t.Context(), f)
			require.NoError(t, err)
			require.True(t, applied, "the breakdown says why it adds nothing")
			require.Zero(t, factor.Points)
			require.Equal(t, "not scored: "+src+" findings are declared in code; the repository's CI graph is not their blast radius", factor.Detail)
			require.Equal(t, ThresholdPipeline, signalFloor(f), "the documented floor is what lifts it")
		})
	}

	// A leaked AWS key read "0 reachable assets" and a leaked OAuth secret
	// "+16: 21 reachable assets": its repository's workflows, not what the
	// credential unlocks, which is not modelled.
	secret := finding.Finding{Source: "ghas_secrets", CheckID: "google_oauth_client_secret", ResourceType: "github_repo",
		ResourceID: "example-org/repo", Severity: finding.SeverityHigh}
	factor, applied, err := source.Evaluate(t.Context(), secret)
	require.NoError(t, err)
	require.True(t, applied)
	require.Zero(t, factor.Points)
	require.Equal(t, "not scored: "+finding.LeakedSecretBlastReason, factor.Detail)

	cloud := finding.Finding{Source: "cspm", ResourceType: "iam_role", ResourceID: "arn:aws:iam::111111111111:role/app"}
	factor, applied, err = source.Evaluate(t.Context(), cloud)
	require.NoError(t, err)
	require.True(t, applied)
	require.Positive(t, factor.Points, "a cloud resource's reach still scores")
}
