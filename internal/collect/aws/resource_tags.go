package aws

import (
	"context"
	"fmt"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	rgt "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Tags for the resource types whose own listing calls do not return them.
// One read-only Resource Groups Tagging API listing per region replaces a
// per-resource ListTagsForResource / GetBucketTagging / DescribeTags fan-out.
// EC2-family collectors read tags from their Describe calls, secrets from
// ListSecrets, and IAM roles and users from GetAccountAuthorizationDetails and
// GetUser: the Tagging API does not cover IAM.

// taggedResourceTypes are the GetResources resource-type filters, so a page is
// spent only on types that need it.
var taggedResourceTypes = []string{
	"s3",
	"rds:db", "rds:cluster",
	"lambda:function",
	"elasticloadbalancing:loadbalancer", "elasticloadbalancing:targetgroup",
	"ecs:cluster", "ecs:service", "ecs:task-definition",
	"ecr:repository",
	"kms:key",
	"eks:cluster",
}

// taggingPageSize is the GetResources maximum.
const taggingPageSize = 100

type taggingAPI interface {
	GetResources(context.Context, *rgt.GetResourcesInput, ...func(*rgt.Options)) (*rgt.GetResourcesOutput, error)
}

func collectResourceTags(ctx context.Context, cfg map[string]string) (map[string]map[string]string, error) {
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("collectResourceTags: %w", err)
	}
	return listResourceTags(ctx, rgt.NewFromConfig(awsCfg))
}

// listResourceTags maps every tagged resource's ARN to its tags. A page error
// fails the whole listing: a short map would read as "untagged" for every
// resource past the failure.
func listResourceTags(ctx context.Context, client taggingAPI) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	var token *string
	for {
		page, err := client.GetResources(ctx, &rgt.GetResourcesInput{
			ResourceTypeFilters: taggedResourceTypes,
			ResourcesPerPage:    awssdk.Int32(taggingPageSize),
			PaginationToken:     token,
		})
		if err != nil {
			return nil, fmt.Errorf("listResourceTags: tag:GetResources: %w", err)
		}
		for _, m := range page.ResourceTagMappingList {
			arn := awssdk.ToString(m.ResourceARN)
			if arn == "" || len(m.Tags) == 0 {
				continue
			}
			tags := make(map[string]string, len(m.Tags))
			for _, t := range m.Tags {
				if k := awssdk.ToString(t.Key); k != "" {
					tags[k] = awssdk.ToString(t.Value)
				}
			}
			out[arn] = tags
		}
		if lastPage(page.PaginationToken) {
			return out, nil
		}
		if err := checkTokenAdvanced(token, page.PaginationToken); err != nil {
			return nil, fmt.Errorf("listResourceTags: %w", err)
		}
		token = page.PaginationToken
	}
}

// stampResourceTags gives every asset that carries no tags of its own the tags
// the Tagging API listed for its ARN. An asset whose collector set tags keeps
// them: that collector read the resource directly.
func stampResourceTags(assets []asset.Asset, tagsByARN map[string]map[string]string) {
	if len(tagsByARN) == 0 {
		return
	}
	for i := range assets {
		a := &assets[i]
		if a.Provider != asset.ProviderAWS || len(a.Tags) > 0 {
			continue
		}
		if tags, ok := tagsByARN[taggingARN(*a)]; ok {
			a.Tags = tags
		}
	}
}

// taggingARN is the ARN the Tagging API lists a resource under. Most assets
// are keyed by ARN already. A bucket is keyed by name, and an unused task
// definition by its family, while the API names the revision.
func taggingARN(a asset.Asset) string {
	switch {
	case a.Type == "s3_bucket" && !strings.HasPrefix(a.ID, "arn:"):
		return "arn:" + partitionFor(a.Region) + ":s3:::" + a.ID
	case a.Type == "ecs_task_definition" && a.Metadata["task_definition_arn"] != "":
		return a.Metadata["task_definition_arn"]
	}
	return a.ID
}
