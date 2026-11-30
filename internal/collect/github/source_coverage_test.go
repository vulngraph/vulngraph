package github

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// repoCoverage returns the coverage metadata of one github_repo asset, keyed
// by declared kind, plus source_coverage.
func repoCoverage(t *testing.T, res collect.Result, repo string) map[string]string {
	t.Helper()
	for _, a := range res.Assets {
		if a.Type != "github_repo" || a.ID != repo {
			continue
		}
		out := map[string]string{sourceCoverageKey: a.Metadata[sourceCoverageKey]}
		for _, kind := range declaredKinds {
			out[kind] = a.Metadata[kind+"_coverage"]
		}
		return out
	}
	require.Failf(t, "no github_repo asset", "%s", repo)
	return nil
}

func TestDegradedRepositoryReadIsPublishedAsCoverageNotAsDeclaresNothing(t *testing.T) {
	complete := map[string]string{
		kindK8sWorkload: coverageComplete, kindTFResource: coverageComplete,
		kindImageBuild: coverageComplete, kindCloudIdentity: coverageComplete, sourceCoverageKey: coverageComplete,
	}
	with := func(overrides map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range complete {
			out[k] = v
		}
		for k, v := range overrides {
			out[k] = v
		}
		return out
	}
	for name, tc := range map[string]struct {
		degrade func(*derivationRepo)
		want    map[string]string
		// emitted is how many declared_k8s_workload rows the read still returns.
		emitted int
	}{
		"complete read": {func(*derivationRepo) {}, complete, 1},
		"tree fetch denied": {
			func(r *derivationRepo) { r.treeStatus = http.StatusForbidden },
			with(map[string]string{kindK8sWorkload: coverageUnknown, kindTFResource: coverageUnknown, kindImageBuild: coverageUnknown, kindCloudIdentity: coverageUnknown, sourceCoverageKey: coverageUnknown}), 0,
		},
		"tree truncated": {
			func(r *derivationRepo) { r.truncated = true },
			with(map[string]string{kindK8sWorkload: coveragePartial, kindTFResource: coveragePartial, kindImageBuild: coveragePartial, kindCloudIdentity: coveragePartial, sourceCoverageKey: coveragePartial}), 1,
		},
		"one manifest unreadable": {
			func(r *derivationRepo) {
				r.files["deploy/worker.yaml"] = derivationManifest
				r.deniedFiles["deploy/worker.yaml"] = true
			},
			with(map[string]string{kindK8sWorkload: coveragePartial, kindImageBuild: coveragePartial, kindCloudIdentity: coveragePartial, sourceCoverageKey: coveragePartial}), 1,
		},
		"manifest cap exceeded": {
			func(r *derivationRepo) {
				for i := range k8sManifestMaxFiles {
					r.files[fmt.Sprintf("zz/%03d.yaml", i)] = "kind: ConfigMap\n"
				}
			},
			with(map[string]string{kindK8sWorkload: coveragePartial, sourceCoverageKey: coveragePartial}), 1,
		},
		"harvest cap exceeded": {
			func(r *derivationRepo) {
				for i := range harvestMaxFiles {
					r.files[fmt.Sprintf("zz/%03d.md", i)] = "notes\n"
				}
			},
			with(map[string]string{kindImageBuild: coveragePartial, kindCloudIdentity: coveragePartial, sourceCoverageKey: coveragePartial}), 1,
		},
		"terraform file too large to read": {
			func(r *derivationRepo) { r.oversized["infra/insecure.tf"] = true },
			with(map[string]string{kindTFResource: coveragePartial, kindImageBuild: coveragePartial, kindCloudIdentity: coveragePartial, sourceCoverageKey: coveragePartial}), 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newDerivationRepo("tree-1")
			tc.degrade(repo)
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo, "org/other": newDerivationRepo("tree-o")})

			res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

			require.Equal(t, tc.want, repoCoverage(t, res, "org/app"))
			require.Equal(t, tc.emitted, assetTypes(res, "org/app")[kindK8sWorkload], "what could be read is still emitted")
			require.Equal(t, complete, repoCoverage(t, res, "org/other"), "one repository's failed read says nothing about another")
		})
	}
}

func TestStoredDerivationKeepsTheCoverageOfTheReadThatProducedIt(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	repo.oversized["docs/roles.md"] = true
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()

	first := derivationSync(t, estate, store, cfg, derivationState())
	require.True(t, store.has("org/app", derivationSources), "a size skip is the same on every read of the tree, so the derivation is stored")
	before := estate.calls("org/app")
	second := derivationSync(t, estate, store, cfg, derivationState())

	require.Equal(t, before.contents, estate.calls("org/app").contents, "the second sync must be served from the stored derivation")
	want := repoCoverage(t, first, "org/app")
	require.Equal(t, coveragePartial, want[kindCloudIdentity])
	require.Equal(t, coverageComplete, want[kindK8sWorkload])
	require.Equal(t, want, repoCoverage(t, second, "org/app"), "re-emitted rows prove what the stored read proved, no more")
}

func TestTerraformCoverageNeedsTheStateReadAsWellAsTheFiles(t *testing.T) {
	for name, tc := range map[string]struct {
		state func() *fakeTFStateReader
		edit  func(*derivationRepo)
		want  string
	}{
		"state read":           {derivationState, func(*derivationRepo) {}, coverageComplete},
		"state ingest unwired": {func() *fakeTFStateReader { return nil }, func(*derivationRepo) {}, coverageUnknown},
		"state object unread":  {func() *fakeTFStateReader { return &fakeTFStateReader{err: errors.New("timeout")} }, func(*derivationRepo) {}, coverageUnknown},
		"state object not JSON": {func() *fakeTFStateReader {
			s := derivationState()
			s.data["state-bucket/org/repo/terraform.tfstate"] = []byte("<html>")
			return s
		}, func(*derivationRepo) {}, coverageUnknown},
		"one of two backends unread": {derivationState, func(r *derivationRepo) {
			r.files["envs/prod/main.tf"] = backendTF("unreadable-bucket")
		}, coveragePartial},
		"resources with no readable backend": {derivationState, func(r *derivationRepo) {
			r.files["infra/main.tf"] = "resource \"aws_iam_role\" \"app\" {}\n"
		}, coverageUnknown},
		"no terraform at all": {derivationState, func(r *derivationRepo) {
			delete(r.files, "infra/main.tf")
			delete(r.files, "infra/insecure.tf")
		}, coverageComplete},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newDerivationRepo("tree-1")
			tc.edit(repo)
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})
			cfg := derivationConfig(t)
			store := newFakeDerivationStore()

			fresh := repoCoverage(t, derivationSync(t, estate, store, cfg, tc.state()), "org/app")
			stored := repoCoverage(t, derivationSync(t, estate, store, cfg, tc.state()), "org/app")

			require.Equal(t, tc.want, fresh[kindTFResource])
			require.Equal(t, coverageComplete, fresh[kindK8sWorkload], "a state read says nothing about the manifests")
			require.Equal(t, fresh, stored, "state is read every sync, so a served derivation reports it the same way")
		})
	}
}

func TestArchivedAndBranchlessRepositoriesAreNotReportedComplete(t *testing.T) {
	require.Equal(t, uniformCoverage(coverageArchived), declaredCoverage(repo{Archived: true, DefaultBranch: "main"}, uniformCoverage(coverageComplete), coverageComplete))
	require.Equal(t, uniformCoverage(coverageUnknown), declaredCoverage(repo{}, uniformCoverage(coverageComplete), coverageComplete))
	require.Equal(t, coverageArchived, sourceCoverageMetadata(uniformCoverage(coverageArchived))[sourceCoverageKey])
	require.Equal(t, coverageUnknown, sourceCoverageMetadata(nil)[sourceCoverageKey], "a repository whose sources were never reached is unknown")
	require.Equal(t, coverageUnknown, sourceCoverageMetadata(nil)[kindK8sWorkload+"_coverage"])
}

// A "#" or "?" in a file name used to end the request path there, so the file
// was never read and the repository looked as if it did not declare it.
func TestFilePathsAreEscapedInTheContentsRequest(t *testing.T) {
	const odd = "deploy/odd name #1 100%?.yaml"
	repo := newDerivationRepo("tree-1")
	repo.defaultBranch = "v1 #stable"
	delete(repo.files, "deploy/api.yaml")
	repo.files[odd] = derivationManifest
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

	var paths []string
	for _, a := range res.Assets {
		if a.Type == kindK8sWorkload {
			paths = append(paths, a.Metadata["path"])
		}
	}
	require.Equal(t, []string{odd}, paths)
	require.Equal(t, coverageComplete, repoCoverage(t, res, "org/app")[sourceCoverageKey])
	require.Equal(t, "a%20b/c%23d%3F/e%25f", escapePath("a b/c#d?/e%f"), "separators stay, everything else in a segment is escaped")
}
