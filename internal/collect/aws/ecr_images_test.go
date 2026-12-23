package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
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
			{RepositoryName: awssdk.String("app"), RepositoryUri: awssdk.String("1.dkr.ecr.eu-west-1.amazonaws.com/app")},
			{RepositoryName: awssdk.String("locked"), RepositoryUri: awssdk.String("1.dkr.ecr.eu-west-1.amazonaws.com/locked")},
		},
		images: map[string][]ecrtypes.ImageDetail{"app": {
			detail("sha256:old", []string{"v1"}, now.Add(-48*time.Hour)),
			detail("sha256:new", []string{"v2"}, now.Add(-time.Hour)),
			detail("not-a-digest", nil, now),
		}},
		denied: map[string]bool{"locked": true},
	}
	listing, err := collectECRImageList(context.Background(), f, "eu-west-1", "1", now)
	require.Error(t, err, "an unreadable repository is reported, not read as empty")
	assert.Contains(t, err.Error(), "locked")
	got := listing.assets
	require.Len(t, got, 2, "what was readable is kept")
	assert.Equal(t, "image/sha256:new", got[0].ID, "newest first")
	assert.Equal(t, "1.dkr.ecr.eu-west-1.amazonaws.com/app:v2", got[0].Metadata["image_ref"])
	assert.Equal(t, "sha256:new", got[0].Metadata["image_id"])
	assert.Equal(t, "true", got[0].Metadata["in_registry"])
	assert.Equal(t, map[string]bool{"1.dkr.ecr.eu-west-1.amazonaws.com/app": true}, listing.complete,
		"only a repository read in full can prove a digest absent; the unreadable one cannot")
}

func TestCollectECRImageList_BoundsPerRepo(t *testing.T) {
	now := time.Now()
	var many []ecrtypes.ImageDetail
	for i := 0; i < ecrImagesPerRepo+10; i++ {
		many = append(many, detail(fmt.Sprintf("sha256:%03d", i), nil, now.Add(-time.Duration(i)*time.Minute)))
	}
	f := fakeECRImages{
		repos:  []ecrtypes.Repository{{RepositoryName: awssdk.String("big"), RepositoryUri: awssdk.String("1.dkr.ecr.x/big")}},
		images: map[string][]ecrtypes.ImageDetail{"big": many},
	}
	listing, err := collectECRImageList(context.Background(), f, "r", "1", now)
	require.NoError(t, err)
	assert.Len(t, listing.assets, ecrImagesPerRepo)
	assert.Equal(t, "image/sha256:000", listing.assets[0].ID)
	assert.Empty(t, listing.complete, "a repository cut at the bound was not listed in full")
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

// An ECS task row of an image in a repository ECR listed in full, but without
// that digest, is proven not in the registry; any other row has no verdict.
func TestStampRegistryAbsence(t *testing.T) {
	const repo = "1.dkr.ecr.eu-west-1.amazonaws.com/web"
	row := func(digest, ref string, meta map[string]string) asset.Asset {
		a := collect.ImageAsset(collect.RunningImage{Ref: ref, Digest: digest}, asset.ProviderAWS, "eu-west-1", "1", time.Now())
		maps.Copy(a.Metadata, meta)
		return a
	}
	cases := []struct {
		name     string
		assets   []asset.Asset
		complete map[string]bool
		want     map[string]string // id -> in_registry ("" = absent)
	}{
		{
			name:     "absent from a fully listed repository",
			assets:   []asset.Asset{row("sha256:gone", repo+":1.0", nil)},
			complete: map[string]bool{repo: true},
			want:     map[string]string{"image/sha256:gone": "false"},
		},
		{
			name: "listed by ECR: the ECS row is left for the merge",
			assets: []asset.Asset{
				row("sha256:here", repo+":1.0", nil),
				row("sha256:here", repo+":1.0", map[string]string{asset.MetaInRegistry: "true"}),
			},
			complete: map[string]bool{repo: true},
			want:     map[string]string{"image/sha256:here": ""},
		},
		{
			name:     "repository not listed in full stays unknown",
			assets:   []asset.Asset{row("sha256:x", repo+":1.0", nil)},
			complete: map[string]bool{},
			want:     map[string]string{"image/sha256:x": ""},
		},
		{
			name:     "another account's repository stays unknown",
			assets:   []asset.Asset{row("sha256:y", "2.dkr.ecr.eu-west-1.amazonaws.com/web:1.0", nil)},
			complete: map[string]bool{repo: true},
			want:     map[string]string{"image/sha256:y": ""},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stampRegistryAbsence(c.assets, c.complete)
			for _, a := range c.assets {
				if a.Metadata[asset.MetaInRegistry] == "true" {
					continue
				}
				assert.Equal(t, c.want[a.ID], a.Metadata[asset.MetaInRegistry], a.ID)
			}
		})
	}
}
