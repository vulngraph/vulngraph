package aws

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	rgt "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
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

// resourceTagSweep gathers each region's Tagging API listing for the sweep,
// and the regions whose listing failed.
type resourceTagSweep struct {
	mu     sync.Mutex
	byARN  map[string]map[string]string
	unread map[string]bool // region → its listing failed
}

func newResourceTagSweep() *resourceTagSweep {
	return &resourceTagSweep{byARN: map[string]map[string]string{}, unread: map[string]bool{}}
}

// task is the region's best-effort tag listing. A failure is no inventory gap,
// so it does not flag the sweep partial (that would hold deletion
// reconciliation on every sync of a role without tag:GetResources). It still
// counts as a refused call for the region-deny verdict, and it marks the
// region's taggable assets tags_unknown (stamp), so their missing tags never
// read as untagged.
func (t *resourceTagSweep) task(ctx context.Context, cfg map[string]string, region, accountID string, tally *sweepTally) func() {
	return func() {
		tags, err := collectResourceTags(ctx, cfg)
		t.mu.Lock()
		defer t.mu.Unlock()
		if err != nil {
			tally.failed(err)
			t.unread[region] = true
			log.FromContext(ctx).Warn().Err(err).Str("region", region).Str("account_id", accountID).
				Msg("resource tags unreadable (check tag:GetResources); S3, RDS, Lambda, ELB, ECS, ECR, KMS and EKS assets in the region are marked tags_unknown this sweep")
			return
		}
		maps.Copy(t.byARN, tags)
	}
}

// stamp gives every asset that carries no tags of its own the tags the Tagging
// API listed for its ARN. An asset whose collector set tags keeps them: that
// collector read the resource directly. A taggable asset in a region whose
// listing failed is marked asset.MetaTagsUnknown instead.
func (t *resourceTagSweep) stamp(assets []asset.Asset) {
	for i := range assets {
		a := &assets[i]
		if a.Provider != asset.ProviderAWS || len(a.Tags) > 0 || !taggedAssetTypes[a.Type] {
			continue
		}
		if tags, ok := t.byARN[taggingARN(*a)]; ok {
			a.Tags = tags
		} else if t.unread[a.Region] && a.Metadata != nil {
			a.Metadata[asset.MetaTagsUnknown] = "true"
		}
	}
}

// taggedAssetTypes are the asset types taggedResourceTypes covers.
var taggedAssetTypes = map[string]bool{
	"s3_bucket": true, "rds_instance": true, "rds_cluster": true, "lambda_function": true,
	"load_balancer": true, lbTargetGroupType: true, "ecs_cluster": true, "ecs_service": true,
	"ecs_task_definition": true, "ecr_repository": true, "kms_key": true, "eks_cluster": true,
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
