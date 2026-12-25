package jobs

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// A connector whose role_arn was repointed at another account lists the new
// account's region in full: that proves nothing about the old account, whose
// stored inventory must not be retired. Only rows of the claim's own account
// are candidates; a row whose account is not yet recorded is never one.
func TestReconcileDeletions_ClaimCoversOnlyItsOwnAccount(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{
		"i-old-account": {AssetType: "ec2_instance", Region: "eu-west-1", AccountID: "111111111111"},
		"i-gone":        {AssetType: "ec2_instance", Region: "eu-west-1", AccountID: "222222222222"},
		"i-unrecorded":  {AssetType: "ec2_instance", Region: "eu-west-1"},
	}
	for _, partial := range []bool{false, true} {
		res := collect.Result{Partial: partial}
		res.MarkCompleteFor("222222222222", "eu-west-1/ec2:instances", []string{"ec2_instance"}, 0)
		store, findings := &delStore{}, &resolveRecorder{}

		reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)

		assert.Equal(t, []string{"i-gone"}, store.recorded, "partial=%t", partial)
	}
}

// A claim with no account (a GitHub or Kubernetes listing) still covers rows
// of any account.
func TestIsCoveredIn_AccountLessClaimCoversAnyAccount(t *testing.T) {
	var res collect.Result
	res.MarkComplete("c/kubernetes:pods", []string{"k8s_pod"}, 0)
	covered := coveredScopes(res.CompletedEnumerations)
	require.True(t, isCoveredIn(covered, "any", "c", "k8s_pod"))
	require.True(t, isCoveredIn(covered, "", "c", "k8s_pod"))

	res = collect.Result{}
	res.MarkCompleteFor("222222222222", "eu-west-1/ec2:instances", []string{"ec2_instance"}, 0)
	covered = coveredScopes(res.CompletedEnumerations)
	require.True(t, isCoveredIn(covered, "222222222222", "eu-west-1", "ec2_instance"))
	require.False(t, isCoveredIn(covered, "111111111111", "eu-west-1", "ec2_instance"))
	require.False(t, isCoveredIn(covered, "", "eu-west-1", "ec2_instance"))
}

// An unchanged asset whose stored row lacks its account is rewritten, so its
// absence can later retire it; one whose row already names it is not.
func TestHashEntries_RecordsTheAccountOfUnchangedRows(t *testing.T) {
	collected := []asset.Asset{
		{ID: "a", Type: "ec2_instance", AccountID: "222222222222"},
		{ID: "b", Type: "ec2_instance", AccountID: "222222222222"},
		{ID: "c", Type: "ec2_instance", AccountID: "222222222222"},
	}
	stored := map[string]connector.StoredAssetHash{
		"a": {AccountID: ""},
		"b": {AccountID: "222222222222"},
	}
	got := hashEntries(collected[2:], collected, stored)
	ids := []string{}
	for _, e := range got {
		ids = append(ids, e.AssetID)
		assert.Equal(t, "222222222222", e.AccountID)
	}
	assert.ElementsMatch(t, []string{"c", "a"}, ids)
}
