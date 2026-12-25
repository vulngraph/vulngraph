package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A leaked AWS key read "no: reaches no other asset" and a leaked OAuth
// client secret "reaches 21 other assets (19 GitHub workflows, ...)": both
// were the repository's CI graph, not what the credential unlocks. An IaC
// declaration took the same walk. Each reads unmeasured with why, the seed
// kept; a finding in the CI itself still walks the repository.
func TestContext_RepoFindingsDoNotInheritTheRepositoryReach(t *testing.T) {
	cases := []struct {
		name  string
		f     finding.Finding
		known bool
	}{
		{"leaked secret", finding.Finding{Source: "ghas_secrets", CheckID: "aws_access_key_id"}, false},
		{"iac declaration", finding.Finding{Source: "iac", CheckID: "aws-eks-public-endpoint",
			Metadata: map[string]string{"iac_file": "experiments/eks/main.tf"}}, false},
		{"dependency alert", finding.Finding{Source: "ghas_code_scanning", CheckID: "js/sql-injection"}, false},
		{"workflow injection", finding.Finding{Source: "ghas_code_scanning", CheckID: "actions/code-injection/critical"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			blast := &typedSeedBlast{seedType: "github_repo", reach: 21}
			svc := NewReadService(blast, nil, nil)
			f := c.f
			f.ID, f.ResourceID, f.ResourceType = "f", "example-org/example-repo", "github_repo"
			pack, err := svc.Context(context.Background(), f)
			require.NoError(t, err)
			require.Equal(t, c.known, pack.Blast.Known)
			if c.known {
				assert.Equal(t, 21, pack.Blast.Count)
				return
			}
			assert.Zero(t, pack.Blast.Count)
			assert.Equal(t, finding.RepoBlastNotItsOwn(f), pack.Blast.UnmeasuredReason)

			br, known := svc.findingBlast(context.Background(), f)
			require.False(t, known)
			require.Len(t, br.Assets, 1, "the seed is kept: it carries the provenance")
			assert.Equal(t, f.ResourceID, br.Assets[0].ID)
		})
	}
}
