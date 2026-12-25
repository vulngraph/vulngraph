package aws

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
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
// The bounds are a safety valve on scan load, not a completeness claim: a
// repository's newest ecrImagesPerRepo pushes are listed, at most
// ecrImagesPerRegion per region. What a bound leaves out is recorded on the
// repository (ecrCoverageAsset), so an image outside the window reads as not
// scanned, never as clean.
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
		listed  int // images emitted in this region, against ecrImagesPerRegion
	)
	for {
		repos, err := client.DescribeRepositories(ctx, &ecr.DescribeRepositoriesInput{NextToken: repoTok})
		if err != nil {
			return assets, fmt.Errorf("collectECRImageList: repositories: %w", err)
		}
		for _, repo := range repos.Repositories {
			if listed >= ecrImagesPerRegion {
				// The region's bound is spent: this repository's images are
				// not listed at all, which is unknown coverage.
				assets = append(assets, ecrCoverageAsset(repo, region, accountID, now, -1, 0, ecrCoverageRegionCap))
				continue
			}
			images, total, err := newestImages(ctx, client, awssdk.ToString(repo.RepositoryName), ecrImagesPerRepo)
			if err != nil {
				failed = append(failed, awssdk.ToString(repo.RepositoryName))
				assets = append(assets, ecrCoverageAsset(repo, region, accountID, now, -1, 0, ecrCoverageUnreadable))
				continue
			}
			uri := awssdk.ToString(repo.RepositoryUri)
			fromRepo := 0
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
				fromRepo++
			}
			listed += fromRepo
			assets = append(assets, ecrCoverageAsset(repo, region, accountID, now, total, fromRepo, ecrCoverageWindowCap))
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

// newestImages returns a repository's newest limit images and how many images
// it holds in all.
func newestImages(ctx context.Context, client ecrImagesAPI, repo string, limit int) ([]ecrtypes.ImageDetail, int, error) {
	var all []ecrtypes.ImageDetail
	var tok *string
	for {
		out, err := client.DescribeImages(ctx, &ecr.DescribeImagesInput{RepositoryName: &repo, NextToken: tok})
		if err != nil {
			return nil, 0, fmt.Errorf("newestImages %s: %w", repo, err)
		}
		all = append(all, out.ImageDetails...)
		if lastPage(out.NextToken) {
			break
		}
		if err := checkTokenAdvanced(tok, out.NextToken); err != nil {
			return nil, 0, fmt.Errorf("newestImages: %w", err)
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
	total := len(all)
	if len(all) > limit {
		all = all[:limit]
	}
	return all, total, nil
}

// Why a repository's image coverage is short of complete.
const (
	ecrCoverageWindowCap  = "newest_window"
	ecrCoverageRegionCap  = "region_cap"
	ecrCoverageUnreadable = "unreadable"
)

// ecrCoverageKey marks an ecr_repository row that carries only the image
// listing's coverage; mergeECRCoverage folds it into the repository's own row.
const ecrCoverageKey = "image_coverage_only"

// ecrCoverageAsset records how much of a repository the image listing covered:
// image_coverage is complete (every image listed), partial (total images,
// images_listed of them listed, the rest past the newest-push window) or
// unknown (total < 0: the images were not read, image_coverage_reason says
// why). Only listed images are scanned, so partial and unknown are never clean.
func ecrCoverageAsset(repo ecrtypes.Repository, region, accountID string, now time.Time, total, listed int, reason string) asset.Asset {
	md := map[string]string{ecrCoverageKey: "true"}
	switch {
	case total < 0:
		md["image_coverage"], md["image_coverage_reason"] = "unknown", reason
	case listed >= total:
		md["image_coverage"] = "complete"
		md["images_in_registry"], md["images_listed"] = strconv.Itoa(total), strconv.Itoa(listed)
	default:
		md["image_coverage"], md["image_coverage_reason"] = "partial", reason
		md["images_in_registry"], md["images_listed"] = strconv.Itoa(total), strconv.Itoa(listed)
	}
	return asset.Asset{ID: awssdk.ToString(repo.RepositoryArn), Type: "ecr_repository", Provider: asset.ProviderAWS,
		Region: region, AccountID: accountID, Metadata: md, DiscoveredAt: now, LastSeen: now}
}

// mergeECRCoverage folds each coverage-only ecr_repository row into the
// repository's own row and drops it. A coverage row whose repository was not
// collected this sweep is dropped too: a row of coverage keys alone is not an
// inventoried repository.
func mergeECRCoverage(assets []asset.Asset) []asset.Asset {
	coverage := map[string]map[string]string{}
	for _, a := range assets {
		if a.Type == "ecr_repository" && a.Metadata[ecrCoverageKey] == "true" {
			coverage[a.ID] = a.Metadata
		}
	}
	if len(coverage) == 0 {
		return assets
	}
	out := assets[:0]
	for _, a := range assets {
		if a.Type == "ecr_repository" && a.Metadata[ecrCoverageKey] == "true" {
			continue
		}
		if md, ok := coverage[a.ID]; ok && a.Type == "ecr_repository" {
			if a.Metadata == nil {
				a.Metadata = map[string]string{}
			}
			for k, v := range md {
				if k != ecrCoverageKey {
					a.Metadata[k] = v
				}
			}
		}
		out = append(out, a)
	}
	return out
}
