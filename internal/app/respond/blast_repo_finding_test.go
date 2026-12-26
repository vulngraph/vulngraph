package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/policy"
)

// The decision for a leaked secret recorded the repository's CI reach as the
// key's: 21 known, or a known 0 that reads "touches nothing". It is unknown,
// and the pack the reasoner reads says why.
func TestDecide_RepoFindingsDoNotInheritTheRepositoryReach(t *testing.T) {
	rsn := &packReasoner{}
	svc := NewService(
		rsn,
		fakeGate{decision: policy.Decision{Escalate: true}},
		fakeConfidence{band: memory.BandInsufficient},
		&typedSeedBlast{seedType: "github_repo", reach: 21},
		&fakeAudit{}, newFakeCache(), nil, nil,
	)
	f := finding.Finding{ID: "f-secret", Source: "ghas_secrets", CheckID: "aws_access_key_id",
		ResourceID: "example-org/example-repo", ResourceType: "github_repo"}
	d, err := svc.Decide(context.Background(), f)
	require.NoError(t, err)
	assert.False(t, d.BlastRadiusKnown)
	assert.Zero(t, d.BlastRadius)
	require.Equal(t, 1, rsn.n)
	assert.False(t, rsn.got.Blast.Known)
	assert.Equal(t, finding.LeakedSecretBlastReason, rsn.got.Blast.UnmeasuredReason)
}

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
