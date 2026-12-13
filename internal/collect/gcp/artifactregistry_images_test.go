package gcp

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	artifactregistry "google.golang.org/api/artifactregistry/v1"
)

type fakeDockerImages struct {
	repos  []*artifactregistry.Repository
	images map[string][]*artifactregistry.DockerImage
}

func (f fakeDockerImages) Locations(context.Context, string) ([]string, error) {
	return []string{"europe-west1"}, nil
}

func (f fakeDockerImages) Repositories(context.Context, string, string) ([]*artifactregistry.Repository, error) {
	return f.repos, nil
}

func (f fakeDockerImages) DockerImages(_ context.Context, repo string) ([]*artifactregistry.DockerImage, error) {
	imgs, ok := f.images[repo]
	if !ok {
		return nil, errors.New("permission denied")
	}
	return imgs, nil
}

func TestCollectRegistryImages(t *testing.T) {
	f := fakeDockerImages{
		repos: []*artifactregistry.Repository{
			{Name: "projects/p/locations/europe-west1/repositories/app", Format: "DOCKER"},
			{Name: "projects/p/locations/europe-west1/repositories/pypi", Format: "PYTHON"},
			{Name: "projects/p/locations/europe-west1/repositories/locked", Format: "DOCKER"},
		},
		images: map[string][]*artifactregistry.DockerImage{
			"projects/p/locations/europe-west1/repositories/app": {
				{Uri: "europe-west1-docker.pkg.dev/p/app/svc@sha256:old", UploadTime: "2026-01-01T00:00:00Z"},
				{Uri: "europe-west1-docker.pkg.dev/p/app/svc@sha256:new", Tags: []string{"v2"}, UploadTime: "2026-12-01T00:00:00Z"},
				{Uri: "no-digest", UploadTime: "2026-12-02T00:00:00Z"},
			},
		},
	}
	got, err := collectRegistryImages(context.Background(), f, "p", time.Now())
	require.Error(t, err, "an unreadable repository is reported, not read as empty")
	assert.Contains(t, err.Error(), "locked")
	require.Len(t, got, 2)
	assert.Equal(t, "image/sha256:new", got[0].ID, "newest first")
	assert.Equal(t, "europe-west1-docker.pkg.dev/p/app/svc:v2", got[0].Metadata["image_ref"])
	assert.Equal(t, "true", got[0].Metadata["in_registry"])
}

func TestCollectRegistryImages_BoundsPerRepo(t *testing.T) {
	var imgs []*artifactregistry.DockerImage
	for i := 0; i < gcpImagesPerRepo+5; i++ {
		imgs = append(imgs, &artifactregistry.DockerImage{
			Uri:        fmt.Sprintf("r/x@sha256:%03d", i),
			UploadTime: fmt.Sprintf("2026-12-01T00:%02d:00Z", i),
		})
	}
	f := fakeDockerImages{
		repos:  []*artifactregistry.Repository{{Name: "repo", Format: "DOCKER"}},
		images: map[string][]*artifactregistry.DockerImage{"repo": imgs},
	}
	got, err := collectRegistryImages(context.Background(), f, "p", time.Now())
	require.NoError(t, err)
	assert.Len(t, got, gcpImagesPerRepo)
}
