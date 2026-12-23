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
// that is also deployed is one node, not two, and collect.MergeImageAssets
// keeps this listing's registry facts on it when an ECS task sees it too.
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

// ecrListing is what one region's ECR read returned: the image assets, and the
// repositories (normalized URIs) whose every image was listed, so a digest
// absent from one of them is proven not to be in it.
type ecrListing struct {
	assets   []asset.Asset
	complete map[string]bool
}

func collectECRImages(ctx context.Context, cfg map[string]string, region, accountID string, now time.Time) (ecrListing, error) {
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return ecrListing{}, fmt.Errorf("collectECRImages: %w", err)
	}
	return collectECRImageList(ctx, ecr.NewFromConfig(awsCfg), region, accountID, now)
}

// collectECRImageList returns what it listed, and an error when any
// repository could not be read: a partial listing is returned with the error
// so the caller keeps what it saw and marks the sweep partial.
func collectECRImageList(ctx context.Context, client ecrImagesAPI, region, accountID string, now time.Time) (ecrListing, error) {
	var (
		out     = ecrListing{complete: map[string]bool{}}
		failed  []string
		repoTok *string
	)
	for {
		repos, err := client.DescribeRepositories(ctx, &ecr.DescribeRepositoriesInput{NextToken: repoTok})
		if err != nil {
			return out, fmt.Errorf("collectECRImageList: repositories: %w", err)
		}
		for _, repo := range repos.Repositories {
			if len(out.assets) >= ecrImagesPerRegion {
				return out, joinFailed(failed)
			}
			images, all, err := newestImages(ctx, client, awssdk.ToString(repo.RepositoryName), ecrImagesPerRepo)
			if err != nil {
				failed = append(failed, awssdk.ToString(repo.RepositoryName))
				continue
			}
			uri := awssdk.ToString(repo.RepositoryUri)
			if uri == "" {
				continue
			}
			if all {
				out.complete[asset.NormalizeImageRef(uri)] = true
			}
			for _, img := range images {
				digest := awssdk.ToString(img.ImageDigest)
				if !strings.HasPrefix(digest, "sha256:") {
					continue
				}
				a := collect.ImageAsset(collect.RunningImage{Ref: uri + tagSuffix(img.ImageTags), Digest: digest},
					asset.ProviderAWS, region, accountID, now)
				a.Metadata[asset.MetaInRegistry] = "true"
				if img.ImagePushedAt != nil {
					a.Metadata["pushed_at"] = img.ImagePushedAt.UTC().Format(time.RFC3339)
				}
				out.assets = append(out.assets, a)
			}
		}
		if lastPage(repos.NextToken) {
			return out, joinFailed(failed)
		}
		if err := checkTokenAdvanced(repoTok, repos.NextToken); err != nil {
			return ecrListing{}, fmt.Errorf("collectECRImageList: %w", err)
		}
		repoTok = repos.NextToken
	}
}

// stampRegistryAbsence records in_registry=false on the container_image rows
// whose repository ECR listed in full (complete) without returning the digest.
// A row of a repository that was not listed in full (more images than the
// per-repository bound, unreadable, another account's) keeps no verdict: its
// absence from the listing proves nothing.
func stampRegistryAbsence(assets []asset.Asset, complete map[string]bool) {
	listed := map[string]bool{}
	for _, a := range assets {
		if a.Type == "container_image" && a.Metadata[asset.MetaInRegistry] == "true" {
			listed[a.ID] = true
		}
	}
	for i := range assets {
		a := &assets[i]
		if a.Type != "container_image" || listed[a.ID] || a.Metadata == nil {
			continue
		}
		if _, ok := a.Metadata[asset.MetaInRegistry]; ok {
			continue
		}
		if complete[asset.NormalizeImageRef(a.Metadata["image_ref"])] {
			a.Metadata[asset.MetaInRegistry] = "false"
		}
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

// newestImages returns the repository's newest images, at most limit; all
// reports whether those are every image it holds.
func newestImages(ctx context.Context, client ecrImagesAPI, repo string, limit int) (images []ecrtypes.ImageDetail, all bool, err error) {
	var tok *string
	for {
		out, err := client.DescribeImages(ctx, &ecr.DescribeImagesInput{RepositoryName: &repo, NextToken: tok})
		if err != nil {
			return nil, false, fmt.Errorf("newestImages %s: %w", repo, err)
		}
		images = append(images, out.ImageDetails...)
		if lastPage(out.NextToken) {
			break
		}
		if err := checkTokenAdvanced(tok, out.NextToken); err != nil {
			return nil, false, fmt.Errorf("newestImages: %w", err)
		}
		tok = out.NextToken
	}
	sort.SliceStable(images, func(i, j int) bool {
		a, b := images[i].ImagePushedAt, images[j].ImagePushedAt
		switch {
		case a == nil:
			return false
		case b == nil:
			return true
		}
		return a.After(*b)
	})
	if len(images) > limit {
		return images[:limit], false, nil
	}
	return images, true, nil
}
