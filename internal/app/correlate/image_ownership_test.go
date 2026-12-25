package correlate

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func liveImage(id, ref string) asset.Asset {
	return asset.Asset{ID: id, Name: ref, Type: "container_image"}
}

// declaredImage is a repository whose workflow pushes the image: a build
// site, the evidence image lineage rests on.
func declaredImage(repo, image, path string) asset.Asset {
	return declaredImageWith(repo, image, path, imageBuildPush)
}

// declaredImageWith is a declared_image_build row with the given
// build_evidence ("" for a row collected before the key existed).
func declaredImageWith(repo, image, path, evidence string) asset.Asset {
	meta := map[string]string{"repo": repo, "image": image, "path": path}
	if evidence != "" {
		meta["build_evidence"] = evidence
	}
	return asset.Asset{
		ID: "declared_image_build:" + repo + ":" + image, Name: image, Type: "declared_image_build",
		Metadata: meta,
	}
}

func repoAsset(full string) asset.Asset {
	return asset.Asset{ID: full, Type: "github_repo"}
}

// The one repository whose workflow pushes the image is its builder: high.
func TestImageOwnership_LoneBuilderIsHigh(t *testing.T) {
	g := NewGraph([]asset.Asset{
		liveImage("image/sha256:aaa", "eu.gcr.io/example-project-a/svc-alpha:0123456789abcdef0123456789abcdef01234567"),
		declaredImage("example-corp/data_svc-alpha", "eu.gcr.io/example-project-a/svc-alpha", ".github/workflows/release.yml"),
		repoAsset("example-corp/data_svc-alpha"),
	})
	edges := ImageOwnership{}.Correlate(g)
	require.Len(t, edges, 1)
	e := edges[0]
	require.Equal(t, "defined_in", e.EdgeType)
	require.Equal(t, "image/sha256:aaa", e.SrcID)
	require.Equal(t, "container_image", e.SrcType)
	require.Equal(t, "example-corp/data_svc-alpha", e.DstID)
	require.Equal(t, "github_repo", e.DstType)
	require.Equal(t, "high", e.Properties["confidence"])
	require.Empty(t, e.Properties["declaring_repos"])
	require.Equal(t, "build_push", e.Properties["provenance"])
	require.Equal(t, ".github/workflows/release.yml", e.Properties["path"])
	require.Equal(t, "correlate", e.Properties["origin"])
}

// The live shape: an upstream image (ghcr.io/<vendor>/<tool>) was linked to
// three repositories because a README and a Terraform file mention it, and
// another team's image to a repository whose release script names it. A
// mention is not lineage: a row whose only evidence is a reference, or that
// carries no evidence at all, links nothing, and a compose build is medium.
// The grade counts only the repositories that build the image.
func TestImageOwnership_MentionsAreNotLineage(t *testing.T) {
	upstream := "ghcr.io/example-vendor/tool"
	g := NewGraph([]asset.Asset{
		liveImage("image/sha256:aaa", upstream+":v1.2.3"),
		declaredImageWith("example-org/docs", upstream, "terraform/README.md", "reference"),
		declaredImageWith("example-org/infra", upstream, "scripts/release.sh", ""),
		repoAsset("example-org/docs"), repoAsset("example-org/infra"),
	})
	require.Empty(t, ImageOwnership{}.Correlate(g), "files that name an image do not make it theirs")

	built := "eu.gcr.io/example-project-a/api"
	g = NewGraph([]asset.Asset{
		liveImage("image/sha256:bbb", built+":1.0"),
		declaredImageWith("example-org/api", built, "docker-compose.yml", "compose_build"),
		declaredImageWith("example-org/gitops", built, "helm/values.yaml", "reference"),
		repoAsset("example-org/api"), repoAsset("example-org/gitops"),
	})
	edges := ImageOwnership{}.Correlate(g)
	require.Len(t, edges, 1, "the gitops mention links nothing")
	require.Equal(t, "example-org/api", edges[0].DstID)
	require.Equal(t, "compose_build", edges[0].Properties["provenance"])
	require.Equal(t, "medium", edges[0].Properties["confidence"], "the one builder, though the gitops repo names it too")
	require.Empty(t, edges[0].Properties["declaring_repos"])
}

// One declaration links EVERY deployed tag and digest of that image — this is
// what makes a single harvested reference worth an edge on all live
// container_image rows rather than only the one tag that happened to be written
// down.
func TestImageOwnership_OneDeclarationCoversEveryDeployedTag(t *testing.T) {
	g := NewGraph([]asset.Asset{
		liveImage("image/sha256:aaa", "eu.gcr.io/example-project-b/app:1111111111aaaaaaaaaa1111111111aaaaaaaaaa"),
		liveImage("image/sha256:bbb", "eu.gcr.io/example-project-b/app:2222222222bbbbbbbbbb2222222222bbbbbbbbbb"),
		liveImage("image/sha256:ccc", "eu.gcr.io/example-project-b/app@sha256:deadbeef"),
		declaredImage("example-corp/mail-service", "eu.gcr.io/example-project-b/app", "deploy/production.yaml"),
		repoAsset("example-corp/mail-service"),
	})
	edges := ImageOwnership{}.Correlate(g)
	require.Len(t, edges, 3)
	require.Equal(t, []string{"image/sha256:aaa", "image/sha256:bbb", "image/sha256:ccc"},
		[]string{edges[0].SrcID, edges[1].SrcID, edges[2].SrcID}, "edges are emitted in a stable order")
}

// Two repos building the same image is real ambiguity (a fork, a migration).
// Both edges are emitted so neither answer is silently dropped, but the
// confidence sits below a lone builder's and the edge carries how many repos
// share the claim.
func TestImageOwnership_TwoDeclaringReposDemoteToLow(t *testing.T) {
	g := NewGraph([]asset.Asset{
		liveImage("image/sha256:aaa", "eu.gcr.io/example-project-a/web-frontend:fedcba9876543210fedcba9876543210fedcba98"),
		declaredImage("example-corp/notifier", "eu.gcr.io/example-project-a/web-frontend", "a.yaml"),
		declaredImage("example-corp/catalog", "eu.gcr.io/example-project-a/web-frontend", "b.yaml"),
		repoAsset("example-corp/notifier"),
		repoAsset("example-corp/catalog"),
	})
	edges := ImageOwnership{}.Correlate(g)
	require.Len(t, edges, 2)
	for _, e := range edges {
		require.Equal(t, "low", e.Properties["confidence"])
		require.Equal(t, "2", e.Properties["declaring_repos"])
	}
}

func TestImageOwnership_DeclaredButNotRunningEmitsNothing(t *testing.T) {
	g := NewGraph([]asset.Asset{
		declaredImage("org/repo", "eu.gcr.io/example-x/retired-service", "values.yaml"),
		repoAsset("org/repo"),
	})
	require.Empty(t, ImageOwnership{}.Correlate(g), "no live image ⇒ no node to anchor the edge to")
}

// A declaration whose repo is not in the inventory (uncollected org, deleted
// repo) must not produce an edge into a node that does not exist — a dangling
// dst is dropped at the graph engine load and reads as an unexplained edge loss.
func TestImageOwnership_UnknownRepoEmitsNothing(t *testing.T) {
	g := NewGraph([]asset.Asset{
		liveImage("image/sha256:aaa", "eu.gcr.io/example-x/svc:v1"),
		declaredImage("org/never-collected", "eu.gcr.io/example-x/svc", "values.yaml"),
	})
	require.Empty(t, ImageOwnership{}.Correlate(g))
}

func TestNormalizeImageRef(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"eu.gcr.io/p/svc:9f2c", "eu.gcr.io/p/svc"},
		{"EU.GCR.IO/p/SVC", "eu.gcr.io/p/svc"},
		{"eu.gcr.io/p/svc@sha256:abc", "eu.gcr.io/p/svc"},
		{"eu.gcr.io/p/svc:tag@sha256:abc", "eu.gcr.io/p/svc"},
		{" eu.gcr.io/p/svc, ", "eu.gcr.io/p/svc"},
		{"localhost:5000/svc", "localhost:5000/svc"}, // host port is not a tag
		{"", ""},
	} {
		require.Equal(t, tc.want, asset.NormalizeImageRef(tc.in), tc.in)
	}
}

// The staged path replays only declared types. The repo row is the edge's
// destination, so the rule must declare github_repo to emit at all, and a repo
// collected after its image and declaration must activate the rule.
func TestImageOwnership_StagedFullAndPartial(t *testing.T) {
	image := liveImage("image/sha256:aaa", "eu.gcr.io/example-project-a/svc-alpha:1.0")
	declaration := declaredImage("example-corp/svc-alpha", "eu.gcr.io/example-project-a/svc-alpha", "helm/values.yaml")
	repo := repoAsset("example-corp/svc-alpha")
	rows := []asset.Asset{
		image, declaration, repo,
		liveImage("image/sha256:bbb", "eu.gcr.io/example-project-a/other:1.0"),
		declaredImage("example-corp/other", "eu.gcr.io/example-project-a/other", "helm/values.yaml"),
		repoAsset("example-corp/other"),
	}
	limits := DefaultStagedViewLimits()
	limits.PageRows = 1
	full := &fakeWriter{}
	_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, full, []Rule{ImageOwnership{}}).WithStagedViews(limits).Correlate(context.Background())
	require.NoError(t, err)
	require.Len(t, full.got, 2)

	for _, changed := range []asset.Asset{image, declaration, repo} {
		t.Run("changed "+changed.Type, func(t *testing.T) {
			partial := &fakeWriter{}
			_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, partial, []Rule{ImageOwnership{}}).WithStagedViews(limits).PartialCorrelate(context.Background(), []string{changed.ID})
			require.NoError(t, err)
			if changed.Type != "container_image" {
				require.ElementsMatch(t, full.got, partial.got, "a changed declaration or repo can alter any image's edge")
				return
			}
			require.Len(t, partial.got, 1, "a changed image is graded against the declarations alone")
			require.Contains(t, full.got, partial.got[0])
			require.Equal(t, changed.ID, partial.got[0].SrcID)
		})
	}
}
