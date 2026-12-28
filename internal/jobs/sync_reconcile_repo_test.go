package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/obs"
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
	res.MarkComplete("example-org/app/github:repo-workflows", []string{"github_workflow"}, 1)
	res.MarkComplete("example-org/app/github:repo-workflows", []string{"github_workflow_reference"}, 0)
	res.MarkComplete("example-org/app/github:repo-workflows", []string{"declared_ci_access"}, 0)
	res.MarkComplete("123/github:repos", []string{"github_repo"}, 1)
	store, findings := &delStore{}, &resolveRecorder{}

	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeGitHub, res, stored, time.Now(), false)

	assert.Equal(t, []string{"github:base:workflow:example-org/app:ci.yml:old"}, store.deleted)
	assert.Positive(t, findings.resolved, "the ghost's findings are closed")
}

// workflowRows is one repository's workflow inventory of all three types.
func workflowRows(repoName string) []asset.Asset {
	return []asset.Asset{
		{ID: "wf:" + repoName + ":ci.yml", Type: "github_workflow", Region: repoName},
		{ID: "wf:" + repoName + ":deploy.yml", Type: "github_workflow", Region: repoName},
		{ID: "wf:" + repoName + ":ci.yml:call:build", Type: "github_workflow_reference", Region: repoName},
		{ID: "wf:" + repoName + ":deploy.yml:aws", Type: "declared_ci_access", Region: repoName},
	}
}

// A repository's workflow claim spans three types. Declared as one count
// summed over them, every type fell short of the sum, so the forget check
// dropped the claim of any repository holding more than one type. Claimed
// type by type, the claim is delivered, the sync retires a removed
// workflow, and both delivery checks agree.
func TestRepoWorkflowClaim_PerTypeCountsAreDeliveredAndRetire(t *testing.T) {
	const name = "example-org/app"
	scope := name + "/github:repo-workflows"
	stored := map[string]connector.StoredAssetHash{
		"wf:" + name + ":removed.yml": {AssetType: "github_workflow", Region: name},
	}
	res := collect.Result{Assets: workflowRows(name)}
	res.MarkComplete(scope, []string{"github_workflow"}, 2)
	res.MarkComplete(scope, []string{"github_workflow_reference"}, 1)
	res.MarkComplete(scope, []string{"declared_ci_access"}, 1)

	delivered := deliveredCounts(res.Assets)
	for _, se := range res.CompletedEnumerations {
		assert.True(t, checkDelivered(se, delivered), se.Types)
	}
	require.Len(t, reconcilableScopes(t.Context(), "conn", res), 3)
	f := &fakeScopeForgetter{}
	evaluateForget(context.Background(), f, obs.New(), "conn", res, time.Now(), true)
	require.Len(t, f.sw.Scope, 3, "no claim is dropped from the forget evaluation")

	store, findings := &delStore{}, &resolveRecorder{}
	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeGitHub, res, stored, time.Now(), false)
	assert.Equal(t, []string{"wf:" + name + ":removed.yml"}, store.deleted, "a removed workflow retires")

	// The old summed shape fails both checks alike, rather than one passing
	// it and the other dropping it.
	summed := collect.Result{Assets: workflowRows(name)}
	summed.MarkComplete(scope, []string{"github_workflow", "github_workflow_reference", "declared_ci_access"}, 4)
	assert.False(t, checkDelivered(summed.CompletedEnumerations[0], delivered))
	assert.Empty(t, reconcilableScopes(t.Context(), "conn", summed))
}

// A row the claim counts that never reached the result still drops that
// type's claim: its stored rows are not retired, while a type that was
// delivered still retires its own.
func TestRepoWorkflowClaim_UndeliveredTypeRetiresNothingOfIt(t *testing.T) {
	const name = "example-org/app"
	scope := name + "/github:repo-workflows"
	stored := map[string]connector.StoredAssetHash{
		"wf:" + name + ":removed.yml":      {AssetType: "github_workflow", Region: name},
		"wf:" + name + ":old.yml:call:old": {AssetType: "github_workflow_reference", Region: name},
	}
	res := collect.Result{Assets: workflowRows(name)}
	res.MarkComplete(scope, []string{"github_workflow"}, 3) // one row lost on the way
	res.MarkComplete(scope, []string{"github_workflow_reference"}, 1)
	res.MarkComplete(scope, []string{"declared_ci_access"}, 1)

	store, findings := &delStore{}, &resolveRecorder{}
	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeGitHub, res, stored, time.Now(), false)
	assert.Equal(t, []string{"wf:" + name + ":old.yml:call:old"}, store.deleted,
		"the undelivered type retires nothing; the delivered one still does")

	f := &fakeScopeForgetter{}
	evaluateForget(context.Background(), f, obs.New(), "conn", res, time.Now(), true)
	require.Len(t, f.sw.Scope, 2, "only the short type's claim is dropped from the forget evaluation")
	for _, se := range f.sw.Scope {
		assert.NotEqual(t, []string{"github_workflow"}, se.Types)
	}
}

// The accounts of an organization connector share a region's scope key, and
// each claims its own listing (MarkCompleteFor). Account A's claim is met
// only by A's rows: B's rows in the same region, delivered in full, must not
// make up for A's lost payload, or A's stored rows would retire as deleted.
func TestAccountClaim_AnotherAccountsRowsDoNotDeliverIt(t *testing.T) {
	const a, b = "111111111111", "222222222222"
	scope := "eu-west-1/ec2:instances"
	stored := map[string]connector.StoredAssetHash{
		"i-a-live": {AssetType: "ec2_instance", Region: "eu-west-1", AccountID: a},
		"i-a-old":  {AssetType: "ec2_instance", Region: "eu-west-1", AccountID: a},
		"i-b-old":  {AssetType: "ec2_instance", Region: "eu-west-1", AccountID: b},
	}
	// A listed two instances, but its rows never reached the result.
	res := collect.Result{Assets: []asset.Asset{
		{ID: "i-b-1", Type: "ec2_instance", Region: "eu-west-1", AccountID: b},
		{ID: "i-b-2", Type: "ec2_instance", Region: "eu-west-1", AccountID: b},
	}}
	res.MarkCompleteFor(a, scope, []string{"ec2_instance"}, 2)
	res.MarkCompleteFor(b, scope, []string{"ec2_instance"}, 2)

	delivered := deliveredCounts(res.Assets)
	assert.False(t, checkDelivered(res.CompletedEnumerations[0], delivered), "A's claim is not delivered by B's rows")
	assert.True(t, checkDelivered(res.CompletedEnumerations[1], delivered))

	store, findings := &delStore{}, &resolveRecorder{}
	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)
	assert.Equal(t, []string{"i-b-old"}, store.deleted, "A retires nothing; B retires its own absent row")

	f := &fakeScopeForgetter{}
	evaluateForget(context.Background(), f, obs.New(), "conn", res, time.Now(), true)
	require.Len(t, f.sw.Scope, 1)
	assert.Equal(t, b, f.sw.Scope[0].Account, "only B's claim reaches the forget evaluation, with its account")
}
