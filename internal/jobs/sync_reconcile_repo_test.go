package jobs

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// A GitHub sweep is partial on nearly every run (a budget cut, an SBOM gap),
// which kept workflow retirement off for good. A repository read in full
// still proves its own workflows: a partial sweep retires the ghost an edit
// left in that repository, and closes its findings, but nothing in a sibling
// repository and nothing only an installation-wide scope would cover.
func TestReconcileDeletions_PartialSweepRetiresAFullyReadRepositorysWorkflows(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{
		"github:base:workflow:example-org/app:ci.yml:old":   {AssetType: "github_workflow", Region: "example-org/app"},
		"github:base:workflow:example-org/other:ci.yml:old": {AssetType: "github_workflow", Region: "example-org/other"},
		"example-org/gone-repo":                             {AssetType: "github_repo", Region: "global"},
	}
	// The edit's replacement, which the repository's claim counts.
	res := collect.Result{Partial: true, Assets: []asset.Asset{
		{ID: "github:base:workflow:example-org/app:ci.yml:new", Type: "github_workflow", Region: "example-org/app"},
	}}
	res.MarkComplete("example-org/app/github:repo-workflows", []string{"github_workflow", "github_workflow_reference", "declared_ci_access"}, 1)
	res.MarkComplete("123/github:repos", []string{"github_repo"}, 1)
	store, findings := &delStore{}, &resolveRecorder{}

	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeGitHub, res, stored, time.Now(), false)

	assert.Equal(t, []string{"github:base:workflow:example-org/app:ci.yml:old"}, store.deleted)
	assert.Positive(t, findings.resolved, "the ghost's findings are closed")
}
