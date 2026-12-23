package aws

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// Registry images become container_image assets so the image-vulnerability
// sweep scans them whether or not a workload runs them yet. The same digest
// keys the same node as a running image (collect.ImageAssetID), so an image
// that is also deployed is one node, not two; collect.MergeImageAssets and
// asset.Service's write keep this listing's registry facts on it when a
// workload's row for the digest is written too.
//
// The bounds are a safety valve on API calls and scan load, not a completeness
// claim: a repository's newest ecrImagesPerRepo pushes are listed, at most
// ecrImagesPerRegion per region.
const (
	ecrImagesPerRepo   = 20
	ecrImagesPerRegion = 500
)

// ecrImagesAPI is the slice of ECR the image listing needs.
type ecrImagesAPI interface {
	DescribeRepositories(context.Context, *ecr.DescribeRepositoriesInput, ...func(*ecr.Options)) (*ecr.DescribeRepositoriesOutput, error)
	DescribeImages(context.Context, *ecr.DescribeImagesInput, ...func(*ecr.Options)) (*ecr.DescribeImagesOutput, error)
}

func collectECRImages(ctx context.Context, cfg map[string]string, region, accountID string, now time.Time) ([]asset.Asset, error) {
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("collectECRImages: %w", err)
	}
	return collectECRImageList(ctx, ecr.NewFromConfig(awsCfg), region, accountID, now)
}

// collectECRImageList returns the assets it listed, and an error when any
// repository could not be read: a partial list is returned with the error so
// the caller keeps what it saw and marks the sweep partial.
func collectECRImageList(ctx context.Context, client ecrImagesAPI, region, accountID string, now time.Time) ([]asset.Asset, error) {
	var (
		assets  []asset.Asset
		failed  []string
		repoTok *string
	)
	for {
		repos, err := client.DescribeRepositories(ctx, &ecr.DescribeRepositoriesInput{NextToken: repoTok})
		if err != nil {
			return assets, fmt.Errorf("collectECRImageList: repositories: %w", err)
		}
		for _, repo := range repos.Repositories {
			if len(assets) >= ecrImagesPerRegion {
				return assets, joinFailed(failed)
			}
			images, err := newestImages(ctx, client, awssdk.ToString(repo.RepositoryName), ecrImagesPerRepo)
			if err != nil {
				failed = append(failed, awssdk.ToString(repo.RepositoryName))
				continue
			}
			uri := awssdk.ToString(repo.RepositoryUri)
			for _, img := range images {
				digest := awssdk.ToString(img.ImageDigest)
				if !strings.HasPrefix(digest, "sha256:") || uri == "" {
					continue
				}
				a := collect.ImageAsset(collect.RunningImage{Ref: uri + tagSuffix(img.ImageTags), Digest: digest},
					asset.ProviderAWS, region, accountID, now)
				a.Metadata[asset.MetaInRegistry] = "true"
				if img.ImagePushedAt != nil {
					a.Metadata["pushed_at"] = img.ImagePushedAt.UTC().Format(time.RFC3339)
				}
				assets = append(assets, a)
			}
		}
		if lastPage(repos.NextToken) {
			return assets, joinFailed(failed)
		}
		if err := checkTokenAdvanced(repoTok, repos.NextToken); err != nil {
			return nil, fmt.Errorf("collectECRImageList: %w", err)
		}
		repoTok = repos.NextToken
	}
}

func joinFailed(failed []string) error {
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("collectECRImageList: images unreadable in %d repositories: %s", len(failed), strings.Join(failed, ", "))
}

// tagSuffix names one of the image's tags after the repository so the display
// name is useful; the digest, not the tag, is the identity. ECR returns a
// digest's tags in no defined order, so the lowest sorted tag is taken: the
// same image always gets the same name.
func tagSuffix(tags []string) string {
	if len(tags) == 0 {
		return ""
	}
	return ":" + slices.Min(tags)
}

func newestImages(ctx context.Context, client ecrImagesAPI, repo string, limit int) ([]ecrtypes.ImageDetail, error) {
	var all []ecrtypes.ImageDetail
	var tok *string
	for {
		out, err := client.DescribeImages(ctx, &ecr.DescribeImagesInput{RepositoryName: &repo, NextToken: tok})
		if err != nil {
			return nil, fmt.Errorf("newestImages %s: %w", repo, err)
		}
		all = append(all, out.ImageDetails...)
		if lastPage(out.NextToken) {
			break
		}
		if err := checkTokenAdvanced(tok, out.NextToken); err != nil {
			return nil, fmt.Errorf("newestImages: %w", err)
		}
		tok = out.NextToken
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i].ImagePushedAt, all[j].ImagePushedAt
		switch {
		case a == nil:
			return false
		case b == nil:
			return true
		}
		return a.After(*b)
	})
	if len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}
