package github

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

const buildPushWorkflow = `on: push
env:
  REGISTRY: ghcr.io
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@v6
        with:
          context: services/api
          push: true
          tags: |
            ghcr.io/org/api:latest
            ghcr.io/org/api:${{ github.sha }}
`

func TestImageBuildSites_WorkflowSteps(t *testing.T) {
	for name, tc := range map[string]struct {
		workflow string
		want     map[string]string // image -> dockerfile the step names
	}{
		"build-push-action with tags and push": {buildPushWorkflow, map[string]string{"ghcr.io/org/api": "services/api/Dockerfile"}},
		"build-push-action that does not push": {`jobs:
  test:
    steps:
      - uses: docker/build-push-action@v6
        with:
          push: false
          tags: ghcr.io/org/api:test
`, map[string]string{}},
		"push omitted is the action's default, no push": {`jobs:
  test:
    steps:
      - uses: docker/build-push-action@v6
        with:
          tags: ghcr.io/org/api:test
`, map[string]string{}},
		"conditional push and a named Dockerfile": {`jobs:
  release:
    steps:
      - uses: docker/build-push-action@v6
        with:
          file: ./docker/worker.Dockerfile
          push: ${{ github.event_name != 'pull_request' }}
          tags: ${{ env.REGISTRY }}/${{ github.repository }}/worker:latest
    env:
      REGISTRY: ghcr.io
`, map[string]string{"ghcr.io/org/app/worker": "docker/worker.Dockerfile"}},
		"tags computed by metadata-action": {`jobs:
  release:
    steps:
      - id: meta
        uses: docker/metadata-action@v5
        with:
          images: |
            ghcr.io/${{ github.repository_owner }}/api
            123456789012.dkr.ecr.eu-west-1.amazonaws.com/team/api
      - uses: docker/build-push-action@v6
        with:
          push: true
          tags: ${{ steps.meta.outputs.tags }}
`, map[string]string{"ghcr.io/org/api": "Dockerfile", "123456789012.dkr.ecr.eu-west-1.amazonaws.com/team/api": "Dockerfile"}},
		"metadata-action without a pushing build": {`jobs:
  plan:
    steps:
      - uses: docker/metadata-action@v5
        with:
          images: ghcr.io/org/api
`, map[string]string{}},
		"docker push through a variable": {`jobs:
  release:
    env:
      IMAGE: eu.gcr.io/project/billing/api
    steps:
      - run: |
          docker pull eu.gcr.io/project/base/golang:1.22
          docker build -t "$IMAGE:$GITHUB_SHA" .
          docker push "$IMAGE:$GITHUB_SHA"
`, map[string]string{"eu.gcr.io/project/billing/api": ""}},
		"buildx build --push across a continuation": {`jobs:
  release:
    steps:
      - run: |
          docker buildx build \
            --tag ghcr.io/org/api:v1 \
            --push .
`, map[string]string{"ghcr.io/org/api": ""}},
		"buildah push": {`jobs:
  release:
    steps:
      - run: buildah push ghcr.io/org/api:v1
`, map[string]string{"ghcr.io/org/api": ""}},
		"ko with KO_DOCKER_REPO": {`jobs:
  release:
    steps:
      - run: ko build --bare ./cmd/api
        env:
          KO_DOCKER_REPO: ghcr.io/org/api
`, map[string]string{"ghcr.io/org/api": ""}},
		"a deploy step that only names the image": {`jobs:
  deploy:
    steps:
      - run: kubectl set image deployment/api api=ghcr.io/org/api:v1
`, map[string]string{}},
		"not YAML": {"jobs: [unclosed\n  ghcr.io/org/api", map[string]string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]string{}
			for img, ev := range imageBuildSites(".github/workflows/release.yml", tc.workflow, "Org/App") {
				require.Equal(t, evidenceBuildPush, ev.Kind)
				require.Equal(t, ".github/workflows/release.yml", ev.Path)
				got[img] = ev.Dockerfile
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestImageBuildSites_OnlyWorkflowAndComposeFilesHoldBuildSites(t *testing.T) {
	require.Empty(t, imageBuildSites("docs/release.yml", buildPushWorkflow, "org/app"), "the same text outside .github/workflows is not a workflow")
	require.Empty(t, imageBuildSites(".github/workflows/nested/release.txt", buildPushWorkflow, "org/app"))
}

func TestImageBuildSites_Compose(t *testing.T) {
	compose := `services:
  api:
    build: ./api
    image: ghcr.io/org/api:dev
  worker:
    build:
      context: ./worker
      dockerfile: Dockerfile.prod
    image: ghcr.io/org/worker
  cache:
    image: ghcr.io/org/redis-mirror:7
  unnamed:
    build: .
`
	got := imageBuildSites("deploy/docker-compose.yml", compose, "org/app")

	require.Equal(t, map[string]imageEvidence{
		"ghcr.io/org/api":    {Kind: evidenceComposeBuild, Path: "deploy/docker-compose.yml", Dockerfile: "deploy/api/Dockerfile"},
		"ghcr.io/org/worker": {Kind: evidenceComposeBuild, Path: "deploy/docker-compose.yml", Dockerfile: "deploy/worker/Dockerfile.prod"},
	}, got, "a service with only image: is a reference, and one with only build: names no image")
}

func TestIsDockerfile(t *testing.T) {
	for p, want := range map[string]bool{
		"Dockerfile": true, "services/api/Dockerfile": true, "Dockerfile.prod": true, "docker/api.dockerfile": true,
		"Containerfile": true, "build/Containerfile.arm64": true, "API.Dockerfile": true,
		"Dockerfile.md": false, "docs/dockerfile-guide.md": false, "dockerfile": false, "Dockerfiles/readme.txt": false,
	} {
		require.Equal(t, want, isDockerfile(p), p)
	}
}

func harvestImages(t *testing.T, files map[string]string) map[string]map[string]string {
	t.Helper()
	c := &Collector{harvestFiles: func(context.Context, string, string, repo) map[string]string { return files }}
	out := map[string]map[string]string{}
	assets, _ := c.collectRepoHarvest(context.Background(), "", "", []repo{{FullName: "org/app", Name: "app", DefaultBranch: "main"}})
	for _, a := range assets {
		if a.Type == kindImageBuild {
			out[a.Metadata["image"]] = a.Metadata
		}
	}
	return out
}

// A FROM line names a base image the repository consumes. Emitting it would
// make every service a declarer of the base image it starts from.
func TestDockerfileFromIsNotABuild(t *testing.T) {
	images := harvestImages(t, map[string]string{
		"Dockerfile":      "FROM ghcr.io/org/base-go:1.22 AS build\nRUN make\nFROM eu.gcr.io/platform/distroless/static\nCOPY --from=build /app /app\n",
		"api.dockerfile":  "FROM ghcr.io/org/base-node:20\n",
		"docs/roles.json": `{"role": "arn:aws:iam::123456789012:role/app"}`,
	})

	require.Empty(t, images, "no declared_image_build row may come from a Dockerfile's FROM lines")
}

func TestImageRowsSayHowTheRepositoryNamesTheImage(t *testing.T) {
	images := harvestImages(t, map[string]string{
		"services/api/Dockerfile":       "FROM ghcr.io/org/base-go:1.22\n",
		"notes/Dockerfile":              "not a recipe: no instruction naming a base\n",
		".github/workflows/release.yml": buildPushWorkflow,
		"docker-compose.yaml":           "services:\n  worker:\n    build: ./worker\n    image: ghcr.io/org/worker\n",
		"helm/values.yaml":              "image: ghcr.io/org/api\nsidecar: ghcr.io/platform/envoy:1.30\n",
		"README.md":                     "Runs ghcr.io/org/api and ghcr.io/org/worker.",
	})

	require.Len(t, images, 3)
	api := images["ghcr.io/org/api"]
	require.Equal(t, evidenceBuildPush, api["build_evidence"], "a push step outranks the files that only mention the image")
	require.Equal(t, ".github/workflows/release.yml", api["path"])
	require.Equal(t, "services/api/Dockerfile", api["dockerfile"])
	require.Equal(t, "1", api["repo_dockerfiles"], "a Dockerfile-named file with no FROM is not a recipe")

	worker := images["ghcr.io/org/worker"]
	require.Equal(t, evidenceComposeBuild, worker["build_evidence"])
	require.Equal(t, "docker-compose.yaml", worker["path"])
	require.Empty(t, worker["dockerfile"], "worker/Dockerfile is not in the repository, so the build site names no recipe")

	envoy := images["ghcr.io/platform/envoy"]
	require.Equal(t, evidenceReference, envoy["build_evidence"], "a mention is still emitted, labelled as one")
	require.Equal(t, "helm/values.yaml", envoy["path"])
	require.Empty(t, envoy["dockerfile"])
}

// The audited false positive: a gitops repository and a README name the image
// exactly as the service repository does. Both rows are kept; only one says
// the repository pushes it.
func TestGitopsMentionIsAReferenceAndTheServiceRepositoryABuildSite(t *testing.T) {
	service, gitops := newDerivationRepo("tree-s"), newDerivationRepo("tree-g")
	service.files = map[string]string{"Dockerfile": "FROM ghcr.io/org/base:1\n", ".github/workflows/release.yml": buildPushWorkflow}
	service.files["services/api/Dockerfile"] = "FROM ghcr.io/org/base:1\n"
	gitops.files = map[string]string{"apps/api/values.yaml": "image: ghcr.io/org/api:1.4.2\n", "README.md": "deploys ghcr.io/org/api"}
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/api": service, "org/gitops": gitops})

	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

	evidence := map[string]string{}
	for _, a := range res.Assets {
		if a.Type == kindImageBuild {
			require.Equal(t, "ghcr.io/org/api", a.Metadata["image"], "the base image of a FROM line must not be declared")
			evidence[a.Metadata["repo"]] = a.Metadata["build_evidence"]
		}
	}
	require.Equal(t, map[string]string{"org/api": evidenceBuildPush, "org/gitops": evidenceReference}, evidence)
	require.Equal(t, coverageComplete, repoCoverage(t, res, "org/api")[kindImageBuild])
}

// Dockerfiles are fetched under the harvest cap and counted in coverage: one
// that cannot be read leaves the repository's image evidence partial.
func TestUnreadableDockerfileLeavesImageCoveragePartial(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	repo.files["Dockerfile"] = "FROM ghcr.io/org/base:1\n"
	repo.deniedFiles["Dockerfile"] = true
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

	coverage := repoCoverage(t, res, "org/app")
	require.Equal(t, coveragePartial, coverage[kindImageBuild])
	require.Equal(t, coverageComplete, coverage[kindK8sWorkload], "the manifest reader does not read Dockerfiles")
	require.True(t, harvestCandidate("build/package/Dockerfile"), "build/ holds generated output, and very often the recipe")
	require.False(t, harvestCandidate("build/output.json"))
	require.False(t, harvestCandidate("vendor/x/Dockerfile"), "vendored recipes are not the repository's own")
	require.False(t, harvestCandidate("test/Dockerfile"))
}
