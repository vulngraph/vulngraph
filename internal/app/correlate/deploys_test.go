package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestGhcrRepo(t *testing.T) {
	tests := []struct {
		image string
		want  string
		ok    bool
	}{
		{"ghcr.io/example/payments-api:v1.2.3", "example/payments-api", true},
		{"ghcr.io/example/payments-api@sha256:abc", "example/payments-api", true},
		{"ghcr.io/example/payments-api/sidecar:latest", "example/payments-api", true},
		{"ghcr.io/example/payments-api", "example/payments-api", true},
		{"gcr.io/proj/app:tag", "", false},
		{"docker.io/library/nginx:latest", "", false},
		{"ghcr.io/example", "", false}, // no repo segment
		{"", "", false},
	}
	for _, tt := range tests {
		got, ok := ghcrRepo(tt.image)
		require.Equalf(t, tt.ok, ok, "ok for %q", tt.image)
		require.Equalf(t, tt.want, got, "repo for %q", tt.image)
	}
}

// A GHCR package is named within its org, not after the repo that builds it:
// ghcr.io/example/payments-api may come from example/monorepo. The path is
// evidence the org publishes an image of that name, which is not repo identity.
func TestDeploysTo_GhcrImageMatch_IsNotRepoIdentity(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "example/payments-api", Type: "github_repo"},
		{ID: "example/monorepo", Type: "github_repo"},
		{ID: "prod/pod/payments-7f", Type: "k8s_pod", Metadata: map[string]string{
			"images": "ghcr.io/example/payments-api:v1,ghcr.io/example/sidecar:v1",
		}},
	})
	edges := DeploysTo{}.Correlate(g)
	require.Len(t, edges, 1, "only the repo that exists in the graph links")
	e := edges[0]
	require.Equal(t, "example/payments-api", e.SrcID)
	require.Equal(t, "github_repo", e.SrcType)
	require.Equal(t, "prod/pod/payments-7f", e.DstID)
	require.Equal(t, EdgeDeploysTo, e.EdgeType)
	require.Equal(t, "medium", e.Properties["confidence"])
	require.Equal(t, "ghcr_image", e.Properties["matched_via"])
	require.Equal(t, edgeOrigin, e.Properties["origin"])
}

func TestDeploysTo_LabelMatch_IsNameOnly(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "example/checkout", Type: "github_repo"},
		{ID: "prod/deploy/checkout", Type: "k8s_deployment", Tags: map[string]string{
			"app.kubernetes.io/name": "checkout",
		}},
	})
	edges := DeploysTo{}.Correlate(g)
	require.Len(t, edges, 1)
	require.Equal(t, "example/checkout", edges[0].SrcID)
	require.Equal(t, "low", edges[0].Properties["confidence"])
	require.Equal(t, "name_only", edges[0].Properties["evidence"])
	require.Equal(t, "label", edges[0].Properties["matched_via"])
}

// An image name matches a repo's short name only as far as the image reference
// shows the repo's org publishes it.
func TestDeploysTo_ImageNameNeedsOwnershipEvidence(t *testing.T) {
	tests := []struct {
		name, image, repo string
		wantConfidence    string // "" = no edge
		wantVia           string
	}{
		{"public image, prefix-stripped repo", "docker.io/bitnami/redis:7", "acme/platform_redis", "", ""},
		{"public image, exact repo name", "docker.io/bitnami/redis:7", "acme/redis", "", ""},
		{"docker hub shorthand", "bitnami/redis:7", "acme/redis", "", ""},
		{"quay namespace of another org", "quay.io/prometheus/node-exporter:v1", "acme/node-exporter", "", ""},
		{"legacy public k8s registry", "k8s.gcr.io/pause:3.9", "acme/pause", "", ""},
		{"public registry, the repo's org namespace", "docker.io/acme/api:1", "acme/api", "medium", "gcr_image"},
		{"docker hub shorthand, the repo's org", "Acme/api:1", "acme/api", "medium", "gcr_image"},
		{"gcr project", "eu.gcr.io/proj/api:1", "acme/api", "medium", "gcr_image"},
		{"artifact registry", "europe-docker.pkg.dev/proj/apps/api@sha256:abc", "acme/api", "medium", "gcr_image"},
		{"ecr", "123456789012.dkr.ecr.eu-west-1.amazonaws.com/api:1", "acme/api", "medium", "gcr_image"},
		{"acr", "acme.azurecr.io/team/api:1", "acme/platform_api", "medium", "gcr_image_domain_prefix"},
		{"unrecognised registry", "registry.internal:5000/team/api:1", "acme/api", "low", "gcr_image"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewGraph([]asset.Asset{
				{ID: tt.repo, Type: "github_repo"},
				{ID: "prod/pod/x", Type: "k8s_pod", Metadata: map[string]string{"images": tt.image}},
			})
			edges := DeploysTo{}.Correlate(g)
			if tt.wantConfidence == "" {
				require.Empty(t, edges)
				return
			}
			require.Len(t, edges, 1)
			require.Equal(t, tt.wantConfidence, edges[0].Properties["confidence"])
			require.Equal(t, tt.wantVia, edges[0].Properties["matched_via"])
			wantEvidence := ""
			if tt.wantConfidence == "low" {
				wantEvidence = "name_only"
			}
			require.Equal(t, wantEvidence, edges[0].Properties["evidence"])
		})
	}
}

// The label and service-name paths use the same repo-name index as the image
// path, prefix-stripped keys included, and grade a name-only hit the same way.
func TestDeploysTo_NameOnlyMatchesAreLowOnEveryPath(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "acme/platform_redis", Type: "github_repo"},
		{ID: "prod/pod/redis-0", Type: "k8s_pod",
			Metadata: map[string]string{"images": "docker.io/bitnami/redis:7"},
			Tags:     map[string]string{"app.kubernetes.io/name": "redis"}},
		{ID: "arn:aws:ecs:eu-west-1:123456789012:service/redis", Type: "ecs_service", Name: "redis"},
	})
	edges := DeploysTo{}.Correlate(g)
	require.Len(t, edges, 2)
	via := map[string]string{}
	for _, e := range edges {
		require.Equal(t, "low", e.Properties["confidence"], e.DstID)
		require.Equal(t, "name_only", e.Properties["evidence"], e.DstID)
		via[e.DstID] = e.Properties["matched_via"]
	}
	require.Equal(t, map[string]string{
		"prod/pod/redis-0": "label",
		"arn:aws:ecs:eu-west-1:123456789012:service/redis": "service_name",
	}, via)
}

func TestDeploysTo_ImageWinsOverLabel_NoDuplicate(t *testing.T) {
	// Same repo reachable by both a GHCR image and a label — emit once, with the
	// stronger (image) evidence.
	g := NewGraph([]asset.Asset{
		{ID: "example/api", Type: "github_repo"},
		{ID: "prod/pod/api", Type: "k8s_pod",
			Metadata: map[string]string{"images": "ghcr.io/example/api:v1"},
			Tags:     map[string]string{"app.kubernetes.io/name": "api"},
		},
	})
	edges := DeploysTo{}.Correlate(g)
	require.Len(t, edges, 1, "one edge per repo→workload pair")
	require.Equal(t, "medium", edges[0].Properties["confidence"])
	require.Equal(t, "ghcr_image", edges[0].Properties["matched_via"])
}

func TestDeploysTo_NoMatch(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "example/other", Type: "github_repo"},
		{ID: "prod/pod/x", Type: "k8s_pod", Metadata: map[string]string{
			"images": "gcr.io/proj/unrelated:v1", // not ghcr, no repo in graph
		}},
	})
	require.Empty(t, DeploysTo{}.Correlate(g))
}

// A short name shared by repos in two orgs identifies neither: each edge is
// demoted and carries the candidate count, whichever repo the view lists first.
func TestDeploysTo_SharedShortNameIsAmbiguous(t *testing.T) {
	repoA := asset.Asset{ID: "orga/api", Type: "github_repo"}
	repoB := asset.Asset{ID: "orgb/api", Type: "github_repo"}
	targets := []asset.Asset{
		{ID: "prod/pod/api-1", Type: "k8s_pod", Metadata: map[string]string{"images": "eu.gcr.io/proj/api:1"}},
		{ID: "prod/deployment/api", Type: "k8s_deployment", Tags: map[string]string{"app.kubernetes.io/name": "api"}},
		{ID: "fn-api", Type: "lambda_function", Name: "api"},
	}
	type link struct{ src, dst, confidence, ambiguous string }
	links := func(repos ...asset.Asset) []link {
		var out []link
		for _, e := range (DeploysTo{}).Correlate(NewGraph(append(repos, targets...))) {
			out = append(out, link{e.SrcID, e.DstID, e.Properties["confidence"], e.Properties["ambiguous_repos"]})
		}
		return out
	}
	want := []link{
		{"orga/api", "prod/pod/api-1", "low", "2"}, {"orgb/api", "prod/pod/api-1", "low", "2"},
		{"orga/api", "prod/deployment/api", "low", "2"}, {"orgb/api", "prod/deployment/api", "low", "2"},
		{"orga/api", "fn-api", "low", "2"}, {"orgb/api", "fn-api", "low", "2"},
	}
	require.ElementsMatch(t, want, links(repoA, repoB))
	require.ElementsMatch(t, want, links(repoB, repoA))

	// A namespace naming one org is evidence for that repo alone.
	one := DeploysTo{}.Correlate(NewGraph([]asset.Asset{repoA, repoB,
		{ID: "prod/pod/api-2", Type: "k8s_pod", Metadata: map[string]string{"images": "docker.io/orga/api:1"}}}))
	require.Len(t, one, 1)
	require.Equal(t, "orga/api", one[0].SrcID)
	require.Equal(t, "medium", one[0].Properties["confidence"])
	require.Empty(t, one[0].Properties["ambiguous_repos"])
}

// The edge for a repo carries the strongest evidence any image gives, not the
// evidence of whichever image the pod lists first.
func TestDeploysTo_BestEvidenceWinsRegardlessOfImageOrder(t *testing.T) {
	tests := []struct {
		name           string
		images         []string
		wantConfidence string
		wantVia        string
	}{
		{"ghcr over a cloud-registry name match",
			[]string{"gcr.io/p/api:1", "ghcr.io/acme/api:1"}, "medium", "ghcr_image"},
		{"owned registry over an unrecognised one",
			[]string{"registry.internal:5000/team/api:1", "eu.gcr.io/p/api:1"}, "medium", "gcr_image"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, images := range [][]string{tt.images, {tt.images[1], tt.images[0]}} {
				g := NewGraph([]asset.Asset{
					{ID: "acme/api", Type: "github_repo"},
					{ID: "prod/pod/api", Type: "k8s_pod", Metadata: map[string]string{
						"images": images[0] + "," + images[1],
					}},
				})
				edges := DeploysTo{}.Correlate(g)
				require.Len(t, edges, 1, images)
				require.Equal(t, tt.wantConfidence, edges[0].Properties["confidence"], images)
				require.Equal(t, tt.wantVia, edges[0].Properties["matched_via"], images)
			}
		})
	}
}
