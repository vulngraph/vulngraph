package jobs

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// A role or bucket a whole listing of its account no longer returns retires
// with its findings, on a partial sweep too (the claim stands on its own
// listing). A role of another account, and every role when the listing was
// not claimed (a partial role listing), keep their rows.
func TestReconcileDeletions_GlobalListingsRetireDeletedRolesAndBuckets(t *testing.T) {
	const acct = "222222222222"
	stored := map[string]connector.StoredAssetHash{
		"arn:aws:iam::222222222222:role/live":  {AssetType: "iam_role", Region: "global", AccountID: acct},
		"arn:aws:iam::222222222222:role/gone":  {AssetType: "iam_role", Region: "global", AccountID: acct},
		"arn:aws:iam::111111111111:role/other": {AssetType: "iam_role", Region: "global", AccountID: "111111111111"},
		"bucket-gone":                          {AssetType: "s3_bucket", Region: "eu-west-1", AccountID: acct},
		"bucket-live":                          {AssetType: "s3_bucket", Region: "us-east-1", AccountID: acct},
	}
	collected := []asset.Asset{
		{ID: "arn:aws:iam::222222222222:role/live", Type: "iam_role", Region: "global", AccountID: acct},
		{ID: "bucket-live", Type: "s3_bucket", Region: "us-east-1", AccountID: acct},
	}
	for _, partial := range []bool{false, true} {
		res := collect.Result{Partial: partial, Assets: collected}
		res.MarkCompleteFor(acct, "global/iam:roles", []string{"iam_role"}, 1)
		res.MarkCompleteFor(acct, "global/s3:buckets", []string{"s3_bucket"}, 1)
		store, findings := &delStore{}, &resolveRecorder{}

		reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)

		assert.ElementsMatch(t, []string{"arn:aws:iam::222222222222:role/gone", "bucket-gone"}, store.recorded, "partial=%t", partial)
		assert.Positive(t, findings.resolved, "partial=%t", partial)
	}

	// No role claim (claimRoleListing refused a partial listing): no role
	// retires, complete sweep or not.
	for _, partial := range []bool{false, true} {
		res := collect.Result{Partial: partial, Assets: collected}
		store, findings := &delStore{}, &resolveRecorder{}

		reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)

		assert.Empty(t, store.recorded, "partial=%t", partial)
		assert.Zero(t, findings.resolved, "partial=%t", partial)
	}
}
