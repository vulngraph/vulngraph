package imagevuln

import (
	"context"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"
)

func manifestOf(config string, layers ...string) *v1.Manifest {
	m := &v1.Manifest{Config: v1.Descriptor{MediaType: types.MediaType(config)}}
	for _, l := range layers {
		m.Layers = append(m.Layers, v1.Descriptor{MediaType: types.MediaType(l)})
	}
	return m
}

func TestNonImageReason(t *testing.T) {
	const ociConfig = "application/vnd.oci.image.config.v1+json"
	tests := []struct {
		name     string
		manifest *v1.Manifest
		skipped  bool
	}{
		{"buildkit attestation manifest", manifestOf(ociConfig, "application/vnd.in-toto+json"), true},
		{"helm chart", manifestOf("application/vnd.cncf.helm.config.v1+json", "application/vnd.cncf.helm.chart.content.v1.tar+gzip"), true},
		{"cosign signature", manifestOf(ociConfig, "application/vnd.dev.cosign.simplesigning.v1+json"), true},
		{"oci 1.1 sbom referrer with empty config", manifestOf("application/vnd.oci.empty.v1+json", "application/spdx+json"), true},
		{"cyclonedx sbom layer only", manifestOf(ociConfig, "application/vnd.cyclonedx+json"), true},
		{"spdx layer", manifestOf(ociConfig, "application/spdx+json"), true},
		{"sigstore bundle layer", manifestOf(ociConfig, "application/vnd.dev.sigstore.bundle.v0.3+json"), true},
		{"notation signature layer", manifestOf(ociConfig, "application/vnd.cncf.notary.signature"), true},
		{"syft sbom layer", manifestOf(ociConfig, "application/vnd.syft+json"), true},
		{"oci empty layer", manifestOf(ociConfig, "application/vnd.oci.empty.v1+json"), true},
		{"helm config over a tar+gzip layer is a real image", manifestOf("application/vnd.cncf.helm.config.v1+json",
			"application/vnd.oci.image.layer.v1.tar+gzip"), false},
		{"oci empty config over a tar+gzip layer is a real image", manifestOf("application/vnd.oci.empty.v1+json",
			"application/vnd.oci.image.layer.v1.tar+gzip"), false},
		{"in-toto config over a tar+gzip layer is a real image", manifestOf("application/vnd.in-toto+json",
			"application/vnd.docker.image.rootfs.diff.tar.gzip"), false},
		{"docker v2 image", manifestOf("application/vnd.docker.container.image.v1+json",
			"application/vnd.docker.image.rootfs.diff.tar.gzip"), false},
		{"oci image with tar+gzip layers", manifestOf(ociConfig,
			"application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.oci.image.layer.v1.tar"), false},
		{"oci image with zstd layer", manifestOf(ociConfig, "application/vnd.oci.image.layer.v1.tar+zstd"), false},
		{"unknown layer type is not skipped", manifestOf(ociConfig, "application/x-something-new"), false},
		{"unknown config type is not skipped", manifestOf("application/x-something-new", "application/vnd.oci.image.layer.v1.tar+gzip"), false},
		{"image layer next to an attestation layer is not skipped", manifestOf(ociConfig,
			"application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.in-toto+json"), false},
		{"unknown layer next to an attestation layer is not skipped", manifestOf(ociConfig,
			"application/x-something-new", "application/vnd.in-toto+json"), false},
		{"no layers is not skipped", manifestOf(ociConfig), false},
		{"nil manifest is not skipped", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.skipped, nonImageReason(tc.manifest) != "")
		})
	}
}

// A real pull of an attestation manifest ends as ErrNotContainerImage before
// any layer is read, not as a corrupt-layer failure.
func TestRegistryImageSource_AttestationIsNotAContainerImage(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	layer := static.NewLayer([]byte(`{"_type":"https://in-toto.io/Statement/v0.1"}`), "application/vnd.in-toto+json")
	img, err := mutate.Append(empty.Image, mutate.Addendum{Layer: layer})
	require.NoError(t, err)
	tag, err := name.NewTag(u.Host + "/test/att:v1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	d, err := img.Digest()
	require.NoError(t, err)

	_, _, err = testSource().Open(context.Background(), tag.String(), d.String())
	require.ErrorIs(t, err, ErrNotContainerImage)
	require.NotErrorIs(t, err, ErrNoManifests)
}
