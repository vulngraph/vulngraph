package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A row replaces the stored row whole; carryForward keeps the facts its writer
// does not know.
func TestIngest_CarriesForwardFactsTheWriterDoesNotKnow(t *testing.T) {
	now := time.Now()
	recent, stale := now.Add(-time.Hour), now.Add(-registryFactHorizon-time.Hour)
	listed := func(seen time.Time) Asset {
		return Asset{ID: "image/sha256:a", Type: "container_image", Provider: ProviderAWS, LastSeen: seen,
			Metadata: map[string]string{MetaInRegistry: "true", MetaPushedAt: "2026-12-01T00:00:00Z"}}
	}
	podRow := Asset{ID: "image/sha256:a", Type: "container_image", Provider: ProviderKubernetes, LastSeen: now,
		Metadata: map[string]string{"image_ref": "web:1"}}
	cases := []struct {
		name         string
		stored       *Asset
		incoming     Asset
		wantRegistry string
		wantPushed   string
		wantProvider Provider
	}{
		{
			name: "a pod's image row keeps the ECR listing's facts", stored: ptr(listed(recent)), incoming: podRow,
			wantRegistry: "true", wantPushed: "2026-12-01T00:00:00Z", wantProvider: ProviderKubernetes,
		},
		{
			name: "a listing older than the horizon no longer vouches for the image", stored: ptr(listed(stale)), incoming: podRow,
			wantRegistry: "", wantPushed: "", wantProvider: ProviderKubernetes,
		},
		{
			name: "nothing stored stays unknown", incoming: podRow,
			wantRegistry: "", wantPushed: "", wantProvider: ProviderKubernetes,
		},
		{
			name:     "an image-scanned package keeps the SBOM's provider",
			stored:   &Asset{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderGitHub, Metadata: map[string]string{}},
			incoming: Asset{ID: "pkg:npm/x@1", Type: "package", Metadata: map[string]string{}}, wantProvider: ProviderGitHub,
		},
		{
			name:     "a package writer that names a provider is not overridden",
			stored:   &Asset{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderGitHub, Metadata: map[string]string{}},
			incoming: Asset{ID: "pkg:npm/x@1", Type: "package", Provider: ProviderAWS, Metadata: map[string]string{}}, wantProvider: ProviderAWS,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeRepo()
			if c.stored != nil {
				f.assets[c.stored.ID] = *c.stored
			}
			in := c.incoming
			in.Metadata = cloneMeta(in.Metadata)
			require.NoError(t, NewService(f).Ingest(context.Background(), []Asset{in}, nil))
			got := f.assets[in.ID]
			require.Equal(t, c.wantRegistry, got.Metadata[MetaInRegistry])
			require.Equal(t, c.wantPushed, got.Metadata[MetaPushedAt])
			require.Equal(t, c.wantProvider, got.Provider)
		})
	}
}

// A carried row read back is still a source: the facts survive a second
// writer that does not know them, but only as of the original listing.
func TestIngest_CarriedFactsKeepTheirListingTime(t *testing.T) {
	listedAt := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	f := newFakeRepo()
	f.assets["image/sha256:a"] = Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: listedAt,
		Metadata: map[string]string{MetaInRegistry: "true"}}
	svc := NewService(f)
	for range 2 {
		row := Asset{ID: "image/sha256:a", Type: "container_image", LastSeen: time.Now(), Metadata: map[string]string{}}
		require.NoError(t, svc.Ingest(context.Background(), []Asset{row}, nil))
	}
	got := f.assets["image/sha256:a"]
	require.Equal(t, "true", got.Metadata[MetaInRegistry])
	require.Equal(t, listedAt.Format(time.RFC3339), got.Metadata[MetaInRegistryAsOf],
		"re-carrying must not refresh the listing time, or a deleted image stays listed forever")
}

func TestIngest_FailedStoredFactsReadFailsTheWrite(t *testing.T) {
	f := newFakeRepo()
	f.carriedErr = errors.New("clickhouse: timeout")
	row := Asset{ID: "image/sha256:a", Type: "container_image", Metadata: map[string]string{}}
	err := NewService(f).Ingest(context.Background(), []Asset{row}, nil)
	require.Error(t, err)
	require.NotContains(t, f.assets, "image/sha256:a", "a row must not be written without its stored facts")
}

func ptr(a Asset) *Asset { return &a }

func cloneMeta(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
