package aws

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// The account-wide listings the global services scope claims complete, so a
// role or bucket a successful listing no longer returns retires like a
// regional resource does (forget's enforceableFamilies). The scope prefix is
// "global", the region every IAM role is stored under.
const (
	globalScopePrefix = "global/"
	iamRolesFamily    = "iam:roles"
	s3BucketsFamily   = "s3:buckets"
)

// claimRoleListing declares the account's role listing complete. collectIAM
// returns roles only from a listing that read every page, and every such role
// carries ciem.MetaAWSRoleListingComplete; one role without the mark means
// the roles did not come from a whole listing, so nothing is claimed and no
// absent role retires; nor is an empty listing. The caller holds the lock
// guarding result.
func claimRoleListing(result *collect.Result, accountID string, assets []asset.Asset) {
	if accountID == "" {
		return
	}
	n := 0
	for _, a := range assets {
		if a.Type != "iam_role" {
			continue
		}
		if a.Metadata[ciem.MetaAWSRoleListingComplete] != "true" {
			return
		}
		n++
	}
	// Every real account holds service-linked roles, so an empty listing is
	// not evidence that its roles are gone: a claim of zero would retire them
	// all.
	if n == 0 {
		return
	}
	result.MarkCompleteFor(accountID, globalScopePrefix+iamRolesFamily, []string{"iam_role"}, n)
}

// claimBucketListing declares the account's bucket listing complete when
// collectS3 emitted every listed bucket (complete). A bucket is stored under
// its own region, so the family is not region-scoped: the claim covers the
// account's buckets in every region. The caller holds the lock guarding
// result.
func claimBucketListing(result *collect.Result, accountID string, assets []asset.Asset, complete bool) {
	if accountID == "" || !complete {
		return
	}
	n := 0
	for _, a := range assets {
		if a.Type == "s3_bucket" {
			n++
		}
	}
	result.MarkCompleteFor(accountID, globalScopePrefix+s3BucketsFamily, []string{"s3_bucket"}, n)
}
