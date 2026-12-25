package aws

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeECRImages struct {
	repos  []ecrtypes.Repository
	images map[string][]ecrtypes.ImageDetail
	denied map[string]bool
}

func (f fakeECRImages) DescribeRepositories(context.Context, *ecr.DescribeRepositoriesInput, ...func(*ecr.Options)) (*ecr.DescribeRepositoriesOutput, error) {
	return &ecr.DescribeRepositoriesOutput{Repositories: f.repos}, nil
}

func (f fakeECRImages) DescribeImages(_ context.Context, in *ecr.DescribeImagesInput, _ ...func(*ecr.Options)) (*ecr.DescribeImagesOutput, error) {
	if f.denied[awssdk.ToString(in.RepositoryName)] {
		return nil, errors.New("AccessDenied")
	}
	return &ecr.DescribeImagesOutput{ImageDetails: f.images[awssdk.ToString(in.RepositoryName)]}, nil
}

func detail(digest string, tags []string, pushed time.Time) ecrtypes.ImageDetail {
	return ecrtypes.ImageDetail{ImageDigest: awssdk.String(digest), ImageTags: tags, ImagePushedAt: &pushed}
}

func TestCollectECRImageList(t *testing.T) {
	now := time.Now()
	f := fakeECRImages{
		repos: []ecrtypes.Repository{
			{RepositoryName: awssdk.String("app"), RepositoryArn: awssdk.String("arn:app"), RepositoryUri: awssdk.String("1.dkr.ecr.eu-west-1.amazonaws.com/app")},
			{RepositoryName: awssdk.String("locked"), RepositoryArn: awssdk.String("arn:locked"), RepositoryUri: awssdk.String("1.dkr.ecr.eu-west-1.amazonaws.com/locked")},
		},
		images: map[string][]ecrtypes.ImageDetail{"app": {
			detail("sha256:old", []string{"v1"}, now.Add(-48*time.Hour)),
			detail("sha256:new", []string{"v2"}, now.Add(-time.Hour)),
			detail("not-a-digest", nil, now),
		}},
		denied: map[string]bool{"locked": true},
	}
	got, err := collectECRImageList(context.Background(), f, "eu-west-1", "1", now)
	require.Error(t, err, "an unreadable repository is reported, not read as empty")
	assert.Contains(t, err.Error(), "locked")
	coverage := repoCoverage(got)
	got = imagesOnly(got)
	require.Len(t, got, 2, "what was readable is kept")
	assert.Equal(t, "image/sha256:new", got[0].ID, "newest first")
	assert.Equal(t, "unknown", coverage["arn:locked"]["image_coverage"], "an unreadable repository's coverage is unknown, never clean")
	assert.Equal(t, "unreadable", coverage["arn:locked"]["image_coverage_reason"])
	assert.Equal(t, "partial", coverage["arn:app"]["image_coverage"], "a listed entry without a digest is not covered")
	assert.Equal(t, "1.dkr.ecr.eu-west-1.amazonaws.com/app:v2", got[0].Metadata["image_ref"])
	assert.Equal(t, "sha256:new", got[0].Metadata["image_id"])
	assert.Equal(t, "true", got[0].Metadata["in_registry"])
}

func TestCollectECRImageList_BoundsPerRepo(t *testing.T) {
	now := time.Now()
	var many []ecrtypes.ImageDetail
	for i := 0; i < ecrImagesPerRepo+10; i++ {
		many = append(many, detail(fmt.Sprintf("sha256:%03d", i), nil, now.Add(-time.Duration(i)*time.Minute)))
	}
	f := fakeECRImages{
		repos:  []ecrtypes.Repository{{RepositoryName: awssdk.String("big"), RepositoryArn: awssdk.String("arn:big"), RepositoryUri: awssdk.String("1.dkr.ecr.x/big")}},
		images: map[string][]ecrtypes.ImageDetail{"big": many},
	}
	got, err := collectECRImageList(context.Background(), f, "r", "1", now)
	require.NoError(t, err)
	md := repoCoverage(got)["arn:big"]
	got = imagesOnly(got)
	assert.Len(t, got, ecrImagesPerRepo)
	assert.Equal(t, "image/sha256:000", got[0].ID)
	// The images past the newest-push window are not scanned: the repository
	// says so rather than reading as covered.
	assert.Equal(t, "partial", md["image_coverage"])
	assert.Equal(t, "newest_window", md["image_coverage_reason"])
	assert.Equal(t, fmt.Sprint(ecrImagesPerRepo+10), md["images_in_registry"])
	assert.Equal(t, fmt.Sprint(ecrImagesPerRepo), md["images_listed"])
}

func imagesOnly(assets []asset.Asset) []asset.Asset {
	var out []asset.Asset
	for _, a := range assets {
		if a.Type == "container_image" {
			out = append(out, a)
		}
	}
	return out
}

func repoCoverage(assets []asset.Asset) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, a := range assets {
		if a.Type == "ecr_repository" {
			out[a.ID] = a.Metadata
		}
	}
	return out
}

// The coverage rows fold into the repository the ECR repository listing
// emitted, and a coverage row with no such repository is dropped.
func TestMergeECRCoverage(t *testing.T) {
	assets := []asset.Asset{
		{ID: "arn:app", Type: "ecr_repository", Metadata: map[string]string{"scan_on_push": "true"}},
		{ID: "image/sha256:a", Type: "container_image"},
		{ID: "arn:app", Type: "ecr_repository", Metadata: map[string]string{ecrCoverageKey: "true", "image_coverage": "complete"}},
		{ID: "arn:orphan", Type: "ecr_repository", Metadata: map[string]string{ecrCoverageKey: "true", "image_coverage": "partial"}},
	}
	got := mergeECRCoverage(assets)
	require.Len(t, got, 2)
	assert.Equal(t, map[string]string{"scan_on_push": "true", "image_coverage": "complete"}, got[0].Metadata)
	assert.Equal(t, "container_image", got[1].Type)
}

func TestTagSuffix_IsIndependentOfTagOrder(t *testing.T) {
	cases := []struct {
		tags []string
		want string
	}{
		{nil, ""},
		{[]string{"v2"}, ":v2"},
		{[]string{"v2", "latest", "v10"}, ":latest"},
		{[]string{"v10", "v2", "latest"}, ":latest"},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, tagSuffix(c.tags), "%v", c.tags)
	}
}
