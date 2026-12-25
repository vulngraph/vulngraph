package aws

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// An AWS-managed policy is one global resource every account attaches: it is
// owned by no account, so its account no longer flips to whichever connector
// wrote it last. A customer-managed policy stays its account's.
func TestAddManaged_AWSManagedPolicyIsNotAccountOwned(t *testing.T) {
	cache := newManagedPolicyCache(nil)
	const awsManaged = "arn:aws:iam::aws:policy/ReadOnlyAccess"
	const customer = "arn:aws:iam::111111111111:policy/app"
	cache.put(awsManaged, `{"Version":"2012-10-17","Statement":[]}`)
	cache.put(customer, `{"Version":"2012-10-17","Statement":[]}`)

	var p principalPolicies
	p.addManaged(context.Background(), cache, []managedPolicyRef{
		{name: "ReadOnlyAccess", arn: awsManaged}, {name: "app", arn: customer},
	}, "arn:aws:iam::111111111111:role/r", "iam_role", "111111111111", time.Now())

	owners := map[string]string{}
	for _, a := range p.assets {
		owners[a.ID] = a.AccountID
		if a.ID == awsManaged {
			require.NotContains(t, a.Metadata, "account_id")
			require.Equal(t, "aws", a.Metadata["managed_by"])
		}
	}
	require.Equal(t, "", owners[awsManaged])
	require.Equal(t, "111111111111", owners[customer])
	require.Len(t, p.edges, 2, "each account's link to the policy is its has_policy edge")
}
