package correlate

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const provenanceRole = "arn:aws:iam::1:role/deploy"

// provenanceFixture is a repo whose workflow declares a role that the role's
// trust policy also admits: the full sweep stores one merged row for the link.
func provenanceFixture() []asset.Asset {
	return []asset.Asset{
		githubTrustRole(provenanceRole, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/api:ref:refs/heads/main"}}`),
		{ID: "acme/api", Type: "github_repo", Name: "api"},
		declaredCIAccessAsset("acme/api", "aws", ".github/workflows/deploy.yml", map[string]string{"target_arn": provenanceRole, "account_id": "1"}),
	}
}

// storedLink is the latest stored row of the repo's federated_access link.
func storedLink(t *testing.T, w *fakeWriter) asset.Edge {
	t.Helper()
	stored, err := w.EdgesOutBatch(context.Background(), []string{"acme/api"}, EdgeFederatedAccess)
	require.NoError(t, err)
	for _, e := range stored {
		if e.DstID == provenanceRole {
			return e
		}
	}
	t.Fatal("no stored federated_access link")
	return asset.Edge{}
}

// A github_repo change re-runs FederationTrust (it reads repos) but not
// CIAccess (it does not), so the partial derives the link from the trust
// policy alone. graph_edges keys on (src, edge_type, dst): written as is, that
// row replaced the merged one and the workflow's evidence vanished until the
// next full sweep, which is why production listed no repo whose CI assumes a
// role. The partial keeps the stored row's other provenance.
func TestPartialCorrelate_KeepsProvenanceItDidNotRederive(t *testing.T) {
	for name, staged := range map[string]bool{"legacy": false, "staged": true} {
		t.Run(name, func(t *testing.T) {
			w := &fakeWriter{}
			loader := fakeLoader{assets: provenanceFixture(), byID: true}
			svc := NewService(loader, w, []Rule{FederationTrust{}, &CIAccess{}})
			if staged {
				svc = NewService(&stagedFakeLoader{fakeLoader: loader}, w, []Rule{FederationTrust{}, &CIAccess{}}).WithStagedViews(DefaultStagedViewLimits())
			}
			_, err := svc.Correlate(context.Background())
			require.NoError(t, err)
			require.Equal(t, "gh_workflow+trust_policy", storedLink(t, w).Properties["provenance"])

			_, err = svc.PartialCorrelate(context.Background(), []string{"acme/api"})
			require.NoError(t, err)
			got := storedLink(t, w).Properties
			require.Equal(t, "gh_workflow+trust_policy", got["provenance"])
			require.Equal(t, ".github/workflows/deploy.yml", got["workflow_path"])
			require.Equal(t, "federation_trust", got["rule"], "the grant stays the base, as in the full sweep")
		})
	}
}

// A partial that re-runs only the workflow declaration keeps the stored trust
// grant as the base (it outranks a declaration), but the declaration's own
// keys come from the fresh run: the stored ones are that producer's earlier,
// superseded output.
func TestWithStoredProvenance_FreshDeclarationKeysWin(t *testing.T) {
	stored := dedupe([]asset.Edge{trustEdge(""), workflowEdge()})[0]
	require.Equal(t, ".github/workflows/deploy.yml", stored.Properties["workflow_path"])
	w := &fakeWriter{got: []asset.Edge{stored}}
	svc := NewService(fakeLoader{}, w, nil)
	fresh := ciAccessEdge("org/app", "arn:aws:iam::1:role/deploy", "iam_role", ".github/workflows/release.yml")
	fresh.Properties["coverage"] = "partial"
	got, err := svc.withStoredProvenance(context.Background(), []asset.Edge{fresh})
	require.NoError(t, err)
	require.Len(t, got, 1)
	p := got[0].Properties
	require.Equal(t, "gh_workflow+trust_policy", p["provenance"])
	require.Equal(t, "federation_trust", p["rule"], "the grant stays the base")
	require.Equal(t, ".github/workflows/release.yml", p["workflow_path"], "the fresh declaration's path, not the stored one")
	require.Equal(t, "partial", p["coverage"])
	require.Equal(t, ".github/workflows/deploy.yml", stored.Properties["workflow_path"], "the stored row's map is not modified")
}

// A stored row whose provenance the new derivation already covers is the same
// derivation superseded: its properties are not carried forward.
func TestWithStoredProvenance_SameDerivationIsReplaced(t *testing.T) {
	old := trustEdge(confidenceMedium)
	w := &fakeWriter{got: []asset.Edge{old}}
	svc := NewService(fakeLoader{}, w, nil)
	got, err := svc.withStoredProvenance(context.Background(), []asset.Edge{trustEdge("")})
	require.NoError(t, err)
	require.Len(t, got, 1)
	_, hasConfidence := got[0].Properties["confidence"]
	require.False(t, hasConfidence, "the stale approximate grade is not kept over the fresh exact one")
}

// The read-back is what keeps the other producer's evidence; a failed read
// writes nothing rather than the row it guards against.
func TestPartialCorrelate_StoredReadFailureWritesNothing(t *testing.T) {
	w := &fakeWriter{got: []asset.Edge{workflowEdge()}, readErr: errors.New("ch down")}
	svc := NewService(fakeLoader{assets: provenanceFixture(), byID: true}, w, []Rule{FederationTrust{}, &CIAccess{}})
	_, err := svc.PartialCorrelate(context.Background(), []string{"acme/api"})
	require.ErrorContains(t, err, "ch down")
	require.Len(t, w.got, 1, "only the row stored before the run")
}
