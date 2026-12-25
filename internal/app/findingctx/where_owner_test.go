package findingctx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

type definedInEdges struct{ edges []asset.Edge }

func (d definedInEdges) EdgesOut(context.Context, string, string) ([]asset.Edge, error) {
	return d.edges, nil
}

func (d definedInEdges) EdgesInto(context.Context, string, string) ([]asset.Edge, error) {
	return nil, nil
}

// The live shape: a GuardDuty finding on an IAM role routed to a person
// "from CODEOWNERS of the declaring repository, low confidence", while the
// same card's origin line said no repository is linked. The owner came from
// a low-confidence defined_in mention (a file that names the role), which the
// origin line never read, and the repository was named nowhere. Both lines
// now read the same claim: the owner names the repository and does not call
// a mention the declaring one, and the origin shows the link as a link.
func TestWhere_OwnerAndOriginNameTheSameRepository(t *testing.T) {
	role := "arn:aws:iam::111111111111:role/ci"
	f := finding.Finding{ID: "f1", Source: "aws_guardduty", ResourceID: role, ResourceType: "iam_role",
		OwnerTeam: "example-owner", OwnerSource: "codeowners", OwnerConfidence: "low"}
	for _, tc := range []struct {
		name       string
		confidence string
		owner      string
		origin     string
		state      WhereState
	}{
		{"a low-confidence mention", "low",
			"@example-owner (from CODEOWNERS of example-org/infra, linked to it at low confidence, not established as the repository that declares it, low confidence)",
			"unknown: example-org/infra is linked to it at low confidence (a file in example-org/infra names it), which does not establish that it declares it; no IaC state or deploy link names one",
			WhereUnknown},
		{"a high-confidence declaration", "high",
			"@example-owner (from CODEOWNERS of example-org/infra, the repository that declares it, low confidence)",
			"declared in example-org/infra (a file in example-org/infra names it)",
			WhereKnown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edges := definedInEdges{edges: []asset.Edge{{SrcID: role, DstID: "example-org/infra", DstType: "github_repo", EdgeType: asset.EdgeTypeDefinedIn,
				Properties: map[string]string{"confidence": tc.confidence, "provenance": "identifier_harvest"}}}}
			s := &Service{ownership: edges}
			link, err := s.ownerLink(t.Context(), f)
			require.NoError(t, err)
			fc := FindingContext{ContextPack: respond.ContextPack{Finding: f}, OwnerLink: link}
			w := buildWhere(fc, false)
			require.Equal(t, tc.owner, w.Owner.Text)
			require.Equal(t, tc.origin, w.Origin.Text)
			require.Equal(t, tc.state, w.Origin.State)
			require.NotContains(t, w.Owner.Text, "the declaring repository", "a repository is named, never an anonymous declaring one")
		})
	}

	// The claim could not be read back: the owner still cites no declaring
	// repository, and the origin says none is linked.
	fc := FindingContext{ContextPack: respond.ContextPack{Finding: f}}
	w := buildWhere(fc, false)
	require.Equal(t, "@example-owner (from CODEOWNERS of a repository linked to it, which could not be read back, low confidence)", w.Owner.Text)
	require.Contains(t, w.Origin.Text, "no repository is linked to it")
}
