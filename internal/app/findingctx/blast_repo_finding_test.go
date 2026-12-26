package findingctx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// A decision recorded before the repository's CI graph stopped counting as an
// IaC declaration's or a leaked secret's blast radius read "build workflows
// reach 140 assets", known, beside a context whose blast is unmeasured. The
// reasoning block reads the recorded count unmeasured, with the same reason;
// a finding in the CI itself keeps it.
func TestContext_RecordedRepoBlastIsNotServedAsKnown(t *testing.T) {
	cases := []struct {
		name  string
		f     finding.Finding
		known bool
	}{
		{"iac declaration", finding.Finding{ID: "f1", Source: "iac", CheckID: "iac-docker-pipe-to-shell",
			Metadata: map[string]string{"iac_file": "docker/packager/binary/Dockerfile"}}, false},
		{"leaked secret", finding.Finding{ID: "f1", Source: "ghas_secrets", CheckID: "aws_access_key_id"}, false},
		{"code scanning", finding.Finding{ID: "f1", Source: "ghas_code_scanning", CheckID: "js/missing-rate-limiting"}, false},
		{"workflow finding", finding.Finding{ID: "f1", Source: "ghas_code_scanning", CheckID: "actions/code-injection/critical"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.f.ResourceID, c.f.ResourceType = "example-org/example-repo", "github_repo"
			reason := fakeReason{entry: reasoncache.Entry{
				ActionClass: "modify", Summary: "pin the script", BlastRadius: 140, BlastRadiusKnown: true,
			}}
			fc, err := svc(fakeFindings{f: c.f}, reason, fakeFactors{}).Context(context.Background(), "f1")
			require.NoError(t, err)
			require.NotNil(t, fc.Reasoning)
			assert.Equal(t, c.known, fc.Reasoning.BlastRadiusKnown)
			if c.known {
				assert.Equal(t, 140, fc.Reasoning.BlastRadius)
				return
			}
			assert.Zero(t, fc.Reasoning.BlastRadius)
			assert.Equal(t, finding.RepoBlastNotItsOwn(c.f), fc.Reasoning.BlastRadiusUnmeasuredReason)
		})
	}
}
