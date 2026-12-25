package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A finding in the CI itself reaches the CI graph: a GitHub Actions rule
// (code injection, untrusted checkout) or any finding in a workflow file is
// scored on the repository's workflows, token scopes and OIDC roles.
func TestBlastRadius_CIDefinitionFindingsScoreTheCIGraph(t *testing.T) {
	source := BlastRadius{Counter: fakeCounter{count: 67}, Sweep: coveredSweep{}}
	for name, f := range map[string]finding.Finding{
		"actions rule":       {Source: "ghas_code_scanning", CheckID: "actions/code-injection/critical"},
		"untrusted checkout": {Source: "ghas_code_scanning", CheckID: "actions/untrusted-checkout/high"},
		"alert in a workflow": {Source: "ghas_code_scanning", CheckID: "js/xss",
			Metadata: map[string]string{finding.CodeScanPathKey: ".github/workflows/release.yml"}},
		"iac on a workflow": {Source: "iac", CheckID: "CKV_GHA_7", Metadata: map[string]string{"iac_file": ".github/workflows/ci.yml"}},
	} {
		t.Run(name, func(t *testing.T) {
			f.ResourceType, f.ResourceID = "github_repo", "example-org/repo"
			factor, applied, err := source.Evaluate(t.Context(), f)
			require.NoError(t, err)
			require.True(t, applied)
			require.Positive(t, factor.Points)
		})
	}
}
