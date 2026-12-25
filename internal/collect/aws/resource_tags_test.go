package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	rgt "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	rgttypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeTagging struct {
	pages []rgt.GetResourcesOutput
	err   error
	sent  []*rgt.GetResourcesInput
}

func (f *fakeTagging) GetResources(_ context.Context, in *rgt.GetResourcesInput, _ ...func(*rgt.Options)) (*rgt.GetResourcesOutput, error) {
	f.sent = append(f.sent, in)
	if f.err != nil {
		return nil, f.err
	}
	i := len(f.sent) - 1
	return &f.pages[i], nil
}

func tagMapping(arn string, kv ...string) rgttypes.ResourceTagMapping {
	m := rgttypes.ResourceTagMapping{ResourceARN: awssdk.String(arn)}
	for i := 0; i+1 < len(kv); i += 2 {
		m.Tags = append(m.Tags, rgttypes.Tag{Key: awssdk.String(kv[i]), Value: awssdk.String(kv[i+1])})
	}
	return m
}

// The regression: S3, RDS, Lambda, ELB, ECS, ECR, KMS and EKS assets carried no
// tags at all, because none of their listing calls return them, so owner and
// environment attribution saw every one as untagged.
func TestResourceTags_StampedByARN(t *testing.T) {
	const (
		fnARN   = "arn:aws:lambda:eu-west-1:111111111111:function:api"
		tdARN   = "arn:aws:ecs:eu-west-1:111111111111:task-definition/batch:7"
		instARN = "i-0example"
	)
	client := &fakeTagging{pages: []rgt.GetResourcesOutput{
		{ResourceTagMappingList: []rgttypes.ResourceTagMapping{
			tagMapping(fnARN, "owner", "team-a", "env", "prod"),
			tagMapping("arn:aws:s3:::example-bucket", "owner", "team-b"),
		}, PaginationToken: awssdk.String("p2")},
		{ResourceTagMappingList: []rgttypes.ResourceTagMapping{
			tagMapping(tdARN, "owner", "team-c"),
			tagMapping(instARN, "owner", "from-tagging"),
		}, PaginationToken: awssdk.String("")},
	}}
	tags, err := listResourceTags(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, client.sent, 2)
	require.Equal(t, "p2", awssdk.ToString(client.sent[1].PaginationToken))
	require.Equal(t, taggedResourceTypes, client.sent[0].ResourceTypeFilters)

	assets := []asset.Asset{
		{ID: fnARN, Type: "lambda_function", Provider: asset.ProviderAWS, Region: "eu-west-1"},
		{ID: "example-bucket", Type: "s3_bucket", Provider: asset.ProviderAWS, Region: "eu-west-1"},
		{ID: "arn:aws:ecs:eu-west-1:111111111111:task-definition/batch", Type: "ecs_task_definition", Provider: asset.ProviderAWS,
			Metadata: map[string]string{"task_definition_arn": tdARN}},
		// A collector that read the resource's own tags keeps them.
		{ID: instARN, Type: "ec2_instance", Provider: asset.ProviderAWS, Tags: map[string]string{"owner": "from-ec2"}},
		{ID: "arn:aws:kms:eu-west-1:111111111111:key/untagged", Type: "kms_key", Provider: asset.ProviderAWS},
	}
	sw := newResourceTagSweep()
	sw.byARN = tags
	sw.stamp(assets)
	require.Equal(t, map[string]string{"owner": "team-a", "env": "prod"}, assets[0].Tags)
	require.Equal(t, map[string]string{"owner": "team-b"}, assets[1].Tags)
	require.Equal(t, map[string]string{"owner": "team-c"}, assets[2].Tags)
	require.Equal(t, map[string]string{"owner": "from-ec2"}, assets[3].Tags)
	require.Empty(t, assets[4].Tags)
}

// A page error fails the listing: a short map would read every resource past
// the failure as untagged.
func TestResourceTags_PageErrorFailsTheListing(t *testing.T) {
	_, err := listResourceTags(context.Background(), &fakeTagging{err: errors.New("AccessDenied")})
	require.Error(t, err)
}

// IAM is outside the Tagging API. A role's tags come whole with
// GetAccountAuthorizationDetails.
func TestIAMTagMap(t *testing.T) {
	require.Equal(t, map[string]string{"owner": "team-a"}, iamTagMap([]iamtypes.Tag{
		{Key: awssdk.String("owner"), Value: awssdk.String("team-a")},
		{Key: awssdk.String(""), Value: awssdk.String("dropped")},
	}))
}

// A role's listed tags reach its asset; RoleDetail.Tags was returned and
// ignored.
func TestCollectRoles_KeepsListedTags(t *testing.T) {
	r := listedRole("tagged")
	r.Tags = []iamtypes.Tag{{Key: awssdk.String("owner"), Value: awssdk.String("team-a")}}
	c := &listingIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{{RoleDetailList: []iamtypes.RoleDetail{r}}}}
	assets, _, err := collectRoles(t.Context(), c, newManagedPolicyCache(c), "1", time.Now())
	require.NoError(t, err)
	require.Equal(t, map[string]string{"owner": "team-a"}, roleByName(t, assets, "tagged").Tags)
}
