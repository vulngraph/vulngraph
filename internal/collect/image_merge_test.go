package collect

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The live bug: an ECS task row and an ECR listing row of the same digest both
// reached the write, and the ECS one landing last erased in_registry and
// pushed_at. Whatever order the collectors appended in, the registry facts
// must survive, and the merged row must be the same.
func TestMergeImageAssets_RegistryFactsSurviveAnyOrder(t *testing.T) {
	now := time.Now()
	img := RunningImage{Ref: "1.dkr.ecr.eu-west-1.amazonaws.com/web:1.2.3", Digest: testDigest}
	ecs := ImageAsset(img, asset.ProviderAWS, "eu-west-1", "1", now)
	ecr := ImageAsset(RunningImage{Ref: "1.dkr.ecr.eu-west-1.amazonaws.com/web:latest", Digest: testDigest},
		asset.ProviderAWS, "eu-west-1", "1", now)
	ecr.Metadata[asset.MetaInRegistry] = "true"
	ecr.Metadata["pushed_at"] = "2026-12-01T00:00:00Z"
	pod := ImageAsset(img, asset.ProviderKubernetes, "prod-cluster", "", now)
	pod.Metadata["cluster"] = "prod-cluster"
	other := asset.Asset{ID: "svc", Type: "ecs_service", Metadata: map[string]string{}}

	orders := [][]asset.Asset{
		{ecs, other, ecr, pod},
		{ecr, ecs, pod, other},
		{pod, ecs, other, ecr},
	}
	var first asset.Asset
	for i, in := range orders {
		cp := make([]asset.Asset, len(in))
		copy(cp, in)
		got := MergeImageAssets(cp)
		require.Len(t, got, 2, "one image row and the untouched service")
		var merged asset.Asset
		for _, a := range got {
			if a.Type == "container_image" {
				merged = a
			}
		}
		assert.Equal(t, "true", merged.Metadata[asset.MetaInRegistry], "order %d", i)
		assert.Equal(t, "2026-12-01T00:00:00Z", merged.Metadata["pushed_at"], "order %d", i)
		assert.Equal(t, "prod-cluster", merged.Metadata["cluster"], "a key only one row has is kept")
		if i == 0 {
			first = merged
			continue
		}
		assert.Equal(t, first, merged, "the merged row must not depend on collection order")
	}
	assert.Equal(t, asset.ProviderAWS, first.Provider, "the registry listing's row is the base")
	assert.Equal(t, "1.dkr.ecr.eu-west-1.amazonaws.com/web:latest", first.Metadata["image_ref"])
}

func TestMergeImageAssets(t *testing.T) {
	early, late := time.Unix(100, 0), time.Unix(200, 0)
	row := func(id string, provider asset.Provider, verdict string, seen time.Time) asset.Asset {
		a := asset.Asset{ID: id, Type: "container_image", Provider: provider, Metadata: map[string]string{}, DiscoveredAt: seen, LastSeen: seen}
		if verdict != "" {
			a.Metadata[asset.MetaInRegistry] = verdict
		}
		return a
	}
	cases := []struct {
		name         string
		in           []asset.Asset
		wantLen      int
		wantVerdict  string
		wantProvider asset.Provider
	}{
		{
			name:    "distinct digests are untouched",
			in:      []asset.Asset{row("image/a", asset.ProviderAWS, "", early), row("image/b", asset.ProviderAWS, "true", early)},
			wantLen: 2,
		},
		{
			name:         "a listing's row is the base whatever its provider",
			in:           []asset.Asset{row("image/a", asset.ProviderAWS, "", early), row("image/a", asset.ProviderGCP, "true", late)},
			wantLen:      1,
			wantVerdict:  "true",
			wantProvider: asset.ProviderGCP,
		},
		{
			name:         "no verdict anywhere stays unknown",
			in:           []asset.Asset{row("image/a", asset.ProviderKubernetes, "", early), row("image/a", asset.ProviderAWS, "", late)},
			wantLen:      1,
			wantVerdict:  "",
			wantProvider: asset.ProviderAWS,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MergeImageAssets(c.in)
			require.Len(t, got, c.wantLen)
			if c.wantLen != 1 {
				return
			}
			assert.Equal(t, c.wantVerdict, got[0].Metadata[asset.MetaInRegistry])
			assert.Equal(t, c.wantProvider, got[0].Provider)
			assert.Equal(t, early, got[0].DiscoveredAt, "earliest discovery kept")
			assert.Equal(t, late, got[0].LastSeen, "latest sighting kept")
		})
	}
}

// Two rows that tie on provider, region, account and name but differ in
// metadata still merge to the same row in either order.
func TestMergeImageAssets_TieBreakIsTotal(t *testing.T) {
	now := time.Now()
	a := asset.Asset{ID: "image/a", Type: "container_image", Name: "app", Metadata: map[string]string{"image_ref": "app:1"}, LastSeen: now}
	b := asset.Asset{ID: "image/a", Type: "container_image", Name: "app", Metadata: map[string]string{"image_ref": "app:2"}, LastSeen: now}
	ab := MergeImageAssets([]asset.Asset{a, b})
	ba := MergeImageAssets([]asset.Asset{b, a})
	require.Len(t, ab, 1)
	assert.Equal(t, ab, ba)
	assert.Equal(t, "app:1", ab[0].Metadata["image_ref"])
}
