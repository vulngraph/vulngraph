package gcp

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	artifactregistry "google.golang.org/api/artifactregistry/v1"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// Registry images become container_image assets so the image-vulnerability
// sweep scans them whether or not a workload runs them yet; the digest keys
// the same node as a running image (collect.ImageAssetID). The bounds are a
// safety valve on API calls and scan load: a repository's newest
// gcpImagesPerRepo uploads are listed, at most gcpImagesPerProject in all.
const (
	gcpImagesPerRepo    = 20
	gcpImagesPerProject = 500
)

// dockerImagesAPI is the slice of Artifact Registry the image listing needs.
type dockerImagesAPI interface {
	Locations(ctx context.Context, projectID string) ([]string, error)
	Repositories(ctx context.Context, projectID, location string) ([]*artifactregistry.Repository, error)
	DockerImages(ctx context.Context, repo string) ([]*artifactregistry.DockerImage, error)
}

// collectRegistryImages lists the newest images of every Docker-format
// repository. A repository that cannot be listed is named in the returned
// error beside what was read, never treated as empty.
func collectRegistryImages(ctx context.Context, client dockerImagesAPI, projectID string, now time.Time) ([]asset.Asset, error) {
	locations, err := client.Locations(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("collectRegistryImages: %w", err)
	}
	var (
		assets []asset.Asset
		failed []string
	)
	for _, loc := range locations {
		repos, err := client.Repositories(ctx, projectID, loc)
		if err != nil {
			failed = append(failed, loc)
			continue
		}
		for _, r := range repos {
			if len(assets) >= gcpImagesPerProject {
				return assets, failedErr(failed)
			}
			if r == nil || r.Name == "" || !strings.EqualFold(r.Format, "DOCKER") {
				continue
			}
			images, err := client.DockerImages(ctx, r.Name)
			if err != nil {
				failed = append(failed, r.Name)
				continue
			}
			sort.SliceStable(images, func(i, j int) bool { return images[i].UploadTime > images[j].UploadTime })
			if len(images) > gcpImagesPerRepo {
				images = images[:gcpImagesPerRepo]
			}
			for _, img := range images {
				if img == nil {
					continue
				}
				ref, digest, ok := strings.Cut(img.Uri, "@")
				if !ok || !strings.HasPrefix(digest, "sha256:") {
					continue
				}
				if len(img.Tags) > 0 {
					ref += ":" + img.Tags[0]
				}
				a := collect.ImageAsset(collect.RunningImage{Ref: ref, Digest: digest}, asset.ProviderGCP, loc, projectID, now)
				a.Metadata["in_registry"] = "true"
				if img.UploadTime != "" {
					a.Metadata["pushed_at"] = img.UploadTime
				}
				assets = append(assets, a)
			}
		}
	}
	return assets, failedErr(failed)
}

func failedErr(failed []string) error {
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("collectRegistryImages: unreadable: %s", strings.Join(failed, ", "))
}

func newDockerImagesClient(ctx context.Context) (dockerImagesAPI, error) {
	svc, err := artifactregistry.NewService(ctx, clientOptions(ctx)...)
	if err != nil {
		return nil, fmt.Errorf("newDockerImagesClient: %w", err)
	}
	return &realDockerImages{realArtifactRegistry: realArtifactRegistry{svc: svc}}, nil
}

type realDockerImages struct{ realArtifactRegistry }

func (r *realDockerImages) DockerImages(ctx context.Context, repo string) ([]*artifactregistry.DockerImage, error) {
	var out []*artifactregistry.DockerImage
	if err := r.svc.Projects.Locations.Repositories.DockerImages.List(repo).Pages(ctx, func(p *artifactregistry.ListDockerImagesResponse) error {
		out = append(out, p.DockerImages...)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("DockerImages %s: %w", repo, err)
	}
	return out, nil
}
