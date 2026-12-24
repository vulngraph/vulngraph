package correlate

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// trustEdge and workflowEdge are the two derivations of one repo → role link:
// the role's trust policy admits the repo, and the repo's workflow declares
// the role.
func trustEdge(confidence string) asset.Edge {
	return githubEdge(asset.Asset{ID: "org/app", Type: "github_repo"}, asset.Asset{ID: "arn:aws:iam::1:role/deploy", Type: "iam_role"}, "repo:org/app:*", confidence != "")
}

func workflowEdge() asset.Edge {
	return ciAccessEdge("org/app", "arn:aws:iam::1:role/deploy", "iam_role", ".github/workflows/deploy.yml")
}

// A repo whose workflow declares a role its trust policy also admits keeps the
// workflow's provenance and path, whichever rule ran first; graph_edges keys on
// (src, edge_type, dst), so one merged row is the only way both survive.
func TestDedupe_MergesWorkflowProvenanceIntoTrustPolicyEdge(t *testing.T) {
	for name, order := range map[string]func() []asset.Edge{
		"trust first":    func() []asset.Edge { return []asset.Edge{trustEdge(""), workflowEdge()} },
		"workflow first": func() []asset.Edge { return []asset.Edge{workflowEdge(), trustEdge("")} },
	} {
		t.Run(name, func(t *testing.T) {
			got := dedupe(order())
			require.Len(t, got, 1)
			p := got[0].Properties
			require.Equal(t, "gh_workflow+trust_policy", p["provenance"])
			require.Equal(t, ".github/workflows/deploy.yml", p["workflow_path"])
			require.Equal(t, "federation_trust", p["rule"], "the grant is the base: a declaration never displaces it")
			require.Equal(t, "github_oidc", p["trust_type"])
			_, hasConfidence := p["confidence"]
			require.False(t, hasConfidence, "an exact trust grant is not downgraded to declared")
		})
	}
}

func TestDedupe_ApproximateTrustKeepsItsConfidence(t *testing.T) {
	got := dedupe([]asset.Edge{workflowEdge(), trustEdge(confidenceMedium)})
	require.Len(t, got, 1)
	require.Equal(t, confidenceMedium, got[0].Properties["confidence"])
	require.Equal(t, "gh_workflow+trust_policy", got[0].Properties["provenance"])
}

func TestDedupe_DeclarationEvidenceSurvives(t *testing.T) {
	g := NewGraph(nil)
	declared := declaredCIEdges(g, asset.Asset{Metadata: map[string]string{"workflow_path": "w.yml", "coverage": "full", "workflow_id": "none"}}, "org/app", "arn:aws:iam::1:role/deploy", "iam_role")
	got := dedupe(append([]asset.Edge{trustEdge("")}, declared...))
	require.Len(t, got, 1)
	require.Equal(t, "declaration", got[0].Properties["evidence"])
	require.Equal(t, "unverified", got[0].Properties["execution"])
	require.Equal(t, "full", got[0].Properties["coverage"])
}

func TestMergeProvenance_IsOrderFreeAndIdempotent(t *testing.T) {
	require.Equal(t, "gh_workflow+trust_policy", mergeProvenance("trust_policy", "gh_workflow"))
	require.Equal(t, "gh_workflow+trust_policy", mergeProvenance("gh_workflow", "trust_policy"))
	require.Equal(t, "gh_workflow+live+trust_policy", mergeProvenance("gh_workflow+live", "trust_policy"))
	require.Equal(t, "gh_workflow+trust_policy", mergeProvenance("gh_workflow+trust_policy", "trust_policy"))
	require.Equal(t, "trust_policy", mergeProvenance("", "trust_policy"))
}

// The staged sweep merges as dedupe does: its index drops a duplicate it has
// already seen, so without the merge the first rule's row would be published.
func TestStagedEdges_MergeWorkflowProvenance(t *testing.T) {
	for name, order := range map[string][]asset.Edge{
		"trust first":    {trustEdge(""), workflowEdge()},
		"workflow first": {workflowEdge(), trustEdge("")},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := newStagedFile(DefaultStagedViewLimits())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			for _, e := range order {
				require.NoError(t, s.StageEdges([]asset.Edge{e}))
			}
			require.NoError(t, s.StageEdges([]asset.Edge{trustEdge("")}), "a repeat that adds nothing is dropped")
			var got []asset.Edge
			_, err = s.Publish(context.Background(), func(page []asset.Edge) error { got = append(got, page...); return nil }, func([]asset.Annotation) error { return nil })
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Equal(t, "gh_workflow+trust_policy", got[0].Properties["provenance"])
			require.Equal(t, ".github/workflows/deploy.yml", got[0].Properties["workflow_path"])
			require.Equal(t, "federation_trust", got[0].Properties["rule"])
		})
	}
}
