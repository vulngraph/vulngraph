package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The regression: a refused tag listing left every taggable asset in the
// region with empty tags, which overwrote the tags stored last sweep and read
// as "untagged", so owner and environment resolution saw a clean answer.
// Those assets are now marked tags_unknown instead.
func TestResourceTags_UnreadRegionMarksTagsUnknown(t *testing.T) {
	sw := newResourceTagSweep()
	sw.unread["eu-west-1"] = true
	assets := []asset.Asset{
		{ID: "arn:aws:lambda:eu-west-1:111111111111:function:api", Type: "lambda_function", Provider: asset.ProviderAWS, Region: "eu-west-1", Metadata: map[string]string{}},
		{ID: "arn:aws:lambda:us-east-1:111111111111:function:api", Type: "lambda_function", Provider: asset.ProviderAWS, Region: "us-east-1", Metadata: map[string]string{}},
		{ID: "i-0example", Type: "ec2_instance", Provider: asset.ProviderAWS, Region: "eu-west-1", Metadata: map[string]string{}},
	}
	sw.stamp(assets)
	require.True(t, asset.TagsUnknown(assets[0]))
	require.False(t, asset.TagsUnknown(assets[1]), "the region's listing succeeded: no tags is an observation")
	require.False(t, asset.TagsUnknown(assets[2]), "EC2 reads its own tags")
}

// A refused GetUser leaves the user's tags unknown, not empty.
func TestCollectUsers_FailedGetUserMarksTagsUnknown(t *testing.T) {
	assets, _, err := collectUsers(context.Background(), failingGetUserIAM{}, newManagedPolicyCache(failingGetUserIAM{}), "111111111111", time.Now())
	require.NoError(t, err)
	var users int
	for _, a := range assets {
		if a.Type == "iam_user" {
			users++
			require.True(t, asset.TagsUnknown(a))
		}
	}
	require.Positive(t, users)
}

type failingGetUserIAM struct{ fakeIAM }

func (failingGetUserIAM) GetUser(context.Context, *iam.GetUserInput, ...func(*iam.Options)) (*iam.GetUserOutput, error) {
	return nil, errors.New("AccessDenied")
}
