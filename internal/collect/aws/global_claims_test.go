package aws

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func wholeListingRole(id string) asset.Asset {
	return asset.Asset{ID: id, Type: "iam_role", Region: "global", Metadata: map[string]string{ciem.MetaAWSRoleListingComplete: "true"}}
}

// A whole role listing is claimed for its account, counting the roles only.
func TestClaimRoleListing_WholeListingIsClaimed(t *testing.T) {
	var res collect.Result
	claimRoleListing(&res, "111111111111", []asset.Asset{
		wholeListingRole("arn:aws:iam::111111111111:role/a"), wholeListingRole("arn:aws:iam::111111111111:role/b"),
		{ID: "arn:aws:iam::111111111111:user/u", Type: "iam_user"},
	})
	require.Equal(t, []collect.ScopeEnumeration{{
		Scope: "global/iam:roles", Types: []string{"iam_role"}, Count: 2, Account: "111111111111",
	}}, res.CompletedEnumerations)
	sc, ok := forget.ParseScope(res.CompletedEnumerations[0].Scope)
	require.True(t, ok, "the claim's family is enforceable")
	require.Equal(t, "global", sc.Region)
	require.Equal(t, []string{"iam_role"}, sc.Family.Types)
	require.True(t, sc.Family.PartialSweepSafe)
}

// A role that did not come from a whole listing means the listing was
// partial: nothing is claimed, so no absent role can retire.
func TestClaimRoleListing_PartialListingClaimsNothing(t *testing.T) {
	var res collect.Result
	unmarked := wholeListingRole("arn:aws:iam::111111111111:role/b")
	delete(unmarked.Metadata, ciem.MetaAWSRoleListingComplete)
	claimRoleListing(&res, "111111111111", []asset.Asset{wholeListingRole("arn:aws:iam::111111111111:role/a"), unmarked})
	require.Empty(t, res.CompletedEnumerations)

	claimRoleListing(&res, "", []asset.Asset{wholeListingRole("arn:aws:iam::111111111111:role/a")})
	require.Empty(t, res.CompletedEnumerations, "no account, no claim")
}

// A bucket listing is claimed only when every listed bucket was emitted.
func TestClaimBucketListing(t *testing.T) {
	buckets := []asset.Asset{
		{ID: "a", Type: "s3_bucket", Region: "eu-west-1"},
		{ID: "b", Type: "s3_bucket", Region: ""},
		{ID: "mrap", Type: "s3_multi_region_access_point"},
	}
	var res collect.Result
	claimBucketListing(&res, "111111111111", buckets, false)
	require.Empty(t, res.CompletedEnumerations, "a dropped bucket claims nothing")
	claimBucketListing(&res, "", buckets, true)
	require.Empty(t, res.CompletedEnumerations, "no account, no claim")

	claimBucketListing(&res, "111111111111", buckets, true)
	require.Equal(t, []collect.ScopeEnumeration{{
		Scope: "global/s3:buckets", Types: []string{"s3_bucket"}, Count: 2, Account: "111111111111",
	}}, res.CompletedEnumerations)
	sc, ok := forget.ParseScope(res.CompletedEnumerations[0].Scope)
	require.True(t, ok)
	require.False(t, sc.Family.RegionScoped, "a bucket is stored under its own region")
	require.True(t, sc.Family.PartialSweepSafe)
}
