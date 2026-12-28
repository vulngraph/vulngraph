package github

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/app/repocache"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// retiredBy returns the ids of the stored declared rows the sync worker's
// deletion reconciliation would treat as deleted after res: rows res no longer
// returns whose (region, type) a completed scope of an audited family covers,
// in a sweep that is not partial. It is jobs.coveredScopes + findDeletedAssets
// restated over forget.ParseScope, the one predicate both share.
func retiredBy(stored []asset.Asset, res collect.Result) []string {
	if res.Partial {
		return nil
	}
	type key struct{ region, typ string }
	covered := map[key]bool{}
	for _, se := range res.CompletedEnumerations {
		sc, ok := forget.ParseScope(se.Scope)
		if !ok {
			continue
		}
		for _, t := range sc.Family.Types {
			covered[key{sc.Region, t}] = true
		}
	}
	seen := map[string]bool{}
	for _, a := range res.Assets {
		seen[a.ID] = true
	}
	var out []string
	for _, a := range stored {
		if _, declared := declaredFamilies[a.Type]; !declared || seen[a.ID] {
			continue
		}
		if covered[key{a.Region, a.Type}] || covered[key{"", a.Type}] {
			out = append(out, a.ID)
		}
	}
	sort.Strings(out)
	return out
}

func declaredRows(res collect.Result, repo string) []asset.Asset {
	var out []asset.Asset
	for _, a := range res.Assets {
		if _, declared := declaredFamilies[a.Type]; declared && a.Metadata["repo"] == repo {
			out = append(out, a)
		}
	}
	return out
}

const (
	appManifestRow = "declared_k8s_workload:org/app:deploy/api.yaml:deployment/billing/api"
	appIdentityRow = "declared_cloud_identity:org/app:docs/roles.md:arn:aws:iam::123456789012:role/hardcoded"
)

func TestDeclaredRowsCarryTheirRepositoryAsRetirementScope(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	res := derivationSync(t, estate, nil, derivationConfig(t), derivationState())

	rows := declaredRows(res, "org/app")
	types := map[string]bool{}
	for _, a := range rows {
		require.Equal(t, "org/app", a.Region, "%s must carry its repository as region: the retirement scope selects by it", a.ID)
		types[a.Type] = true
	}
	require.Len(t, types, len(declaredKinds), "fixture must produce every declared kind")
	for _, kind := range declaredKinds {
		sc, ok := forget.ParseScope("org/app/" + declaredFamilies[kind])
		require.True(t, ok, "%s must be an audited family", declaredFamilies[kind])
		require.Equal(t, "org/app", sc.Region)
		require.Equal(t, []string{kind}, sc.Family.Types)
	}
}

func TestCompleteReadRetiresExactlyTheRowsItNoLongerDerives(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/other": newDerivationRepo("tree-o")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())
	require.Empty(t, retiredBy(first.Assets, first))

	// The ARN is removed from the file; everything else is untouched.
	estate.edit(func(repos map[string]*derivationRepo) {
		repos["org/app"].treeSHA = "tree-2"
		repos["org/app"].files["docs/roles.md"] = "no identities here"
	})
	second := derivationSync(t, estate, store, cfg, derivationState())

	require.Equal(t, []string{appIdentityRow}, retiredBy(first.Assets, second),
		"only the row the complete read no longer derives is retired, and nothing from another repository")
}

func TestIncompleteReadRetiresNothing(t *testing.T) {
	// The Terraform read is its own reader: where it alone saw every .tf file
	// of the emptied repository, it alone may retire its row.
	terraformOnly := []string{"declared_tf_resource:org/app:state-bucket/org/repo/terraform.tfstate:aws_iam_role.app"}
	for name, tc := range map[string]struct {
		degrade func(*derivationRepo)
		retired []string
	}{
		"tree fetch denied": {func(r *derivationRepo) { r.treeStatus = http.StatusForbidden }, nil},
		"tree truncated":    {func(r *derivationRepo) { r.truncated = true }, nil},
		"archived":          {func(r *derivationRepo) { r.archived = true }, nil},
		"one file unreadable": {func(r *derivationRepo) {
			r.files["deploy/worker.yaml"] = derivationManifest
			r.deniedFiles["deploy/worker.yaml"] = true
		}, terraformOnly},
		"file cap exceeded": {func(r *derivationRepo) {
			for i := range harvestMaxFiles {
				r.files[fmt.Sprintf("zz/%03d.yaml", i)] = "kind: ConfigMap\n"
			}
		}, terraformOnly},
	} {
		t.Run(name, func(t *testing.T) {
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/other": newDerivationRepo("tree-o")})
			cfg := derivationConfig(t)
			store := newFakeDerivationStore()
			first := derivationSync(t, estate, store, cfg, derivationState())

			// Every declaration is deleted from org/app, and the read that
			// would show it is degraded. org/other loses one, read in full.
			estate.edit(func(repos map[string]*derivationRepo) {
				app := repos["org/app"]
				app.treeSHA = "tree-2"
				app.files = map[string]string{"README.md": "emptied"}
				tc.degrade(app)
				repos["org/other"].treeSHA = "tree-o2"
				delete(repos["org/other"].files, "docs/roles.md")
			})
			second := derivationSync(t, estate, store, cfg, derivationState())

			var fromApp, fromOther []string
			for _, id := range retiredBy(first.Assets, second) {
				if strings.Contains(id, ":org/app:") {
					fromApp = append(fromApp, id)
				} else {
					fromOther = append(fromOther, id)
				}
			}
			require.Equal(t, tc.retired, fromApp, "an incomplete read proves nothing about what its repository declares")
			require.Equal(t, []string{"declared_cloud_identity:org/other:docs/roles.md:arn:aws:iam::123456789012:role/hardcoded"}, fromOther,
				"another repository's complete read still retires its own rows")
		})
	}
}

func TestMovedManifestIsOwnedByTheNewRepositoryOnly(t *testing.T) {
	a, b := newDerivationRepo("tree-a"), newDerivationRepo("tree-b")
	delete(b.files, "deploy/api.yaml")
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": a, "org/b": b})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())
	require.Equal(t, 1, assetTypes(first, "org/app")[kindK8sWorkload])
	require.Zero(t, assetTypes(first, "org/b")[kindK8sWorkload])

	estate.edit(func(repos map[string]*derivationRepo) {
		repos["org/b"].treeSHA = "tree-b2"
		repos["org/b"].files["deploy/api.yaml"] = repos["org/app"].files["deploy/api.yaml"]
		repos["org/app"].treeSHA = "tree-a2"
		delete(repos["org/app"].files, "deploy/api.yaml")
	})
	second := derivationSync(t, estate, store, cfg, derivationState())

	retired := retiredBy(first.Assets, second)
	require.Contains(t, retired, appManifestRow, "the repository that no longer holds the manifest stops declaring the workload")
	require.Equal(t, 1, assetTypes(second, "org/b")[kindK8sWorkload])
	require.Zero(t, assetTypes(second, "org/app")[kindK8sWorkload])
}

func TestIncompleteRepositoryListingRetiresNothing(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/other": newDerivationRepo("tree-o")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())

	// The listing reports more repositories than it returned.
	estate.edit(func(repos map[string]*derivationRepo) {
		repos["org/app"].treeSHA = "tree-2"
		repos["org/app"].files = map[string]string{"README.md": "emptied"}
	})
	three := 3
	estate.listTotal = &three
	second := derivationSync(t, estate, store, cfg, derivationState())

	require.True(t, second.Partial)
	for _, se := range second.CompletedEnumerations {
		sc, ok := forget.ParseScope(se.Scope)
		// A listed repository's own workflows rest on its workflow directory
		// read alone, not on the listing (markWorkflowsComplete): that claim
		// stands for a repository the listing returned, and only for one.
		if name, wf := strings.CutSuffix(se.Scope, "/"+repoWorkflowsFamily); wf {
			require.Contains(t, []string{"org/app", "org/other"}, name, se.Scope)
			continue
		}
		require.False(t, ok && sc.Family.PerRepository, "%s claimed complete under an incomplete repository listing", se.Scope)
	}
	require.Empty(t, retiredBy(first.Assets, second))
}

func TestRowsServedFromAStoredDerivationRetireOnlyWhatIsNoLongerDerived(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	state := derivationState()
	first := derivationSync(t, estate, store, cfg, state)
	before := estate.calls("org/app")

	second := derivationSync(t, estate, store, cfg, state)
	require.Equal(t, before.contents, estate.calls("org/app").contents, "the second sync must be served from the stored derivation")
	require.Empty(t, retiredBy(first.Assets, second), "a served derivation still derives every row of its tree")
	for _, kind := range declaredKinds {
		require.Contains(t, completedScopes(second), "org/app/"+declaredFamilies[kind],
			"a stored derivation is a complete read of that tree, so it proves the same enumeration")
	}

	// `terraform destroy`: the tree is unchanged, the state no longer holds the role.
	state.data["state-bucket/org/repo/terraform.tfstate"] = []byte(`{"resources":[]}`)
	third := derivationSync(t, estate, store, cfg, state)
	require.Equal(t, before.contents, estate.calls("org/app").contents)
	retired := retiredBy(first.Assets, third)
	require.Len(t, retired, 1)
	require.Contains(t, retired[0], "declared_tf_resource:org/app:")
}

// The hazard of retiring declared rows without knowing which repositories
// were read: the request budget runs out after two of five repositories, the
// other three return nothing, and "nothing" must not read as "deleted".
func TestExhaustedRequestBudgetKeepsTheUnreadRepositoriesRows(t *testing.T) {
	names := []string{"org/r1", "org/r2", "org/r3", "org/r4", "org/r5"}
	repos := map[string]*derivationRepo{}
	for _, name := range names {
		repos[name] = newDerivationRepo("tree-" + name)
	}
	estate := newDerivationEstate(t, repos)
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())
	for _, name := range names {
		require.Len(t, declaredRows(first, name), len(declaredRows(first, "org/r1")))
		require.NotEmpty(t, declaredRows(first, name))
	}

	// Every repository changed, so none can be served from the store; the
	// budget is spent before r3.
	estate.edit(func(repos map[string]*derivationRepo) {
		for _, name := range names {
			repos[name].treeSHA += "-2"
		}
		delete(repos["org/r2"].files, "deploy/api.yaml")
		for _, name := range names[2:] {
			repos[name].rateLimited = true
		}
	})
	second := derivationSync(t, estate, store, cfg, derivationState())

	require.False(t, second.Partial, "the repository listing itself was complete, so the sweep is not partial")
	require.Equal(t, []string{
		"declared_image_build:org/r2:ghcr.io/org/api",
		"declared_k8s_workload:org/r2:deploy/api.yaml:deployment/billing/api",
	}, retiredBy(first.Assets, second), "only the repository that was read and changed loses rows: the manifest and the image it named")
	for _, name := range names[2:] {
		require.Empty(t, declaredRows(second, name), "fixture: the unread repositories must emit nothing")
		require.Equal(t, coverageUnknown, repoCoverage(t, second, name)[sourceCoverageKey])
	}
}

func TestDeclaredCountMatchesWhatIsDelivered(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/other": newDerivationRepo("tree-o")})
	res := derivationSync(t, estate, nil, derivationConfig(t), derivationState())

	claimed := 0
	for _, se := range res.CompletedEnumerations {
		sc, ok := forget.ParseScope(se.Scope)
		if !ok || !sc.Family.PerRepository {
			continue
		}
		claimed++
		require.Len(t, se.Types, 1, "%s: the sync checks each type against the count, so a claim names one", se.Scope)
		delivered := 0
		for _, a := range res.Assets {
			if a.Region == sc.Region && slices.Contains(se.Types, a.Type) {
				delivered++
			}
		}
		require.Equal(t, delivered, se.Count, se.Scope)
	}
	// Each repository claims every declared kind and each of its workflow types.
	require.Equal(t, 2*(len(declaredKinds)+len(repoWorkflowTypes)), claimed)
}

func envTF(key string) string {
	return "terraform {\n  backend \"s3\" {\n    bucket = \"state-bucket\"\n    key    = \"" + key + "\"\n  }\n}\n\n" +
		"resource \"aws_iam_role\" \"app\" {\n  name = \"app\"\n}\n"
}

func envState(arn string) []byte {
	return []byte(`{"resources":[{"mode":"managed","type":"aws_iam_role","name":"app","instances":[{"attributes":{"arn":"` + arn + `","id":"app"}}]}]}`)
}

// envs/dev and envs/prod both declare aws_iam_role.app. Keyed on the block
// address they shared one row, and the role whose row lost had no owner.
func TestTerraformEnvironmentsSharingABlockAddressAreSeparateRows(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	delete(repo.files, "infra/main.tf")
	repo.files["envs/dev/main.tf"] = envTF("envs/dev/terraform.tfstate")
	repo.files["envs/prod/main.tf"] = envTF("envs/prod/terraform.tfstate")
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})
	state := &fakeTFStateReader{data: map[string][]byte{
		"state-bucket/envs/dev/terraform.tfstate":  envState("arn:aws:iam::111111111111:role/app"),
		"state-bucket/envs/prod/terraform.tfstate": envState("arn:aws:iam::222222222222:role/app"),
	}}
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()

	res := derivationSync(t, estate, store, cfg, state)

	targets := map[string]string{}
	for _, a := range res.Assets {
		if a.Type == kindTFResource {
			targets[a.ID] = a.Metadata["target_arn"]
		}
	}
	require.Equal(t, map[string]string{
		"declared_tf_resource:org/app:state-bucket/envs/dev/terraform.tfstate:aws_iam_role.app":  "arn:aws:iam::111111111111:role/app",
		"declared_tf_resource:org/app:state-bucket/envs/prod/terraform.tfstate:aws_iam_role.app": "arn:aws:iam::222222222222:role/app",
	}, targets)

	// The row stored under the old id is no longer derived, so the same
	// complete read that emits the two new rows retires it. Its stored hash
	// carries the repository because migration 00014 backfills it.
	legacy := asset.Asset{ID: "declared_tf_resource:org/app:aws_iam_role.app", Type: kindTFResource, Region: "org/app"}
	require.Equal(t, []string{legacy.ID}, retiredBy([]asset.Asset{legacy}, res))
}

func idsOf(assets []asset.Asset) []string {
	out := make([]string, 0, len(assets))
	for _, a := range assets {
		out = append(out, a.ID)
	}
	sort.Strings(out)
	return out
}

// A repository deleted, transferred or removed from the installation simply
// stops being listed. Its rows are retired once a complete listing no longer
// holds it, and its stored derivations go with it.
func TestRepositoryThatLeftTheInstallationRetiresItsRowsAndIsPruned(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/gone": newDerivationRepo("tree-g")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())
	gone := declaredRows(first, "org/gone")
	require.NotEmpty(t, gone)
	require.True(t, store.has("org/gone", derivationSources))

	estate.edit(func(repos map[string]*derivationRepo) { delete(repos, "org/gone") })
	second := derivationSync(t, estate, store, cfg, derivationState())

	require.Equal(t, idsOf(gone), retiredBy(first.Assets, second), "every declared row of the departed repository, and no other")
	require.False(t, store.has("org/gone", derivationSources), "a departed repository's derivation is pruned")
	require.False(t, store.has("org/gone", derivationSBOM))
	require.True(t, store.has("org/app", derivationSources))

	// Retirement may need a later sweep (this one could have been partial for
	// another reason), so the departure is still reported on the next sync.
	third := derivationSync(t, estate, store, cfg, derivationState())
	require.Equal(t, idsOf(gone), retiredBy(first.Assets, third))

	// Past the retention period the marker is dropped and nothing is claimed.
	store.edit("org/gone", "departed", func(e *repocache.Entry) { e.StoredAt = time.Now().Add(-departedRetention - time.Hour) })
	fourth := derivationSync(t, estate, store, cfg, derivationState())
	require.Empty(t, retiredBy(first.Assets, fourth))
	require.False(t, store.has("org/gone", "departed"))
}

func TestReturningRepositoryIsNoLongerDeparted(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/back": newDerivationRepo("tree-b")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())
	saved := estate.repos["org/back"]
	estate.edit(func(repos map[string]*derivationRepo) { delete(repos, "org/back") })
	require.NotEmpty(t, retiredBy(first.Assets, derivationSync(t, estate, store, cfg, derivationState())))

	estate.edit(func(repos map[string]*derivationRepo) { repos["org/back"] = saved })
	returned := derivationSync(t, estate, store, cfg, derivationState())

	require.Empty(t, retiredBy(first.Assets, returned))
	require.False(t, store.has("org/back", "departed"))
	require.Len(t, declaredRows(returned, "org/back"), len(declaredRows(first, "org/back")))
}

func TestDepartureIsNotClaimedWithoutACompleteListingOrAWorkingStore(t *testing.T) {
	for name, tc := range map[string]struct {
		degrade func(*derivationEstate, *fakeDerivationStore)
		store   bool
	}{
		"repository listing incomplete": {func(e *derivationEstate, _ *fakeDerivationStore) {
			three := 3
			e.listTotal = &three
		}, true},
		"store unreadable": {func(_ *derivationEstate, s *fakeDerivationStore) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.getErr = errors.New("postgres unavailable")
		}, true},
		"no store wired": {func(*derivationEstate, *fakeDerivationStore) {}, false},
	} {
		t.Run(name, func(t *testing.T) {
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/gone": newDerivationRepo("tree-g")})
			cfg := derivationConfig(t)
			store := newFakeDerivationStore()
			var wired DerivationStore
			if tc.store {
				wired = store
			}
			first := derivationSync(t, estate, wired, cfg, derivationState())

			estate.edit(func(repos map[string]*derivationRepo) { delete(repos, "org/gone") })
			tc.degrade(estate, store)
			second := derivationSync(t, estate, wired, cfg, derivationState())

			require.Empty(t, retiredBy(first.Assets, second), "a repository is not known to have left, so its rows are kept")
			for _, se := range second.CompletedEnumerations {
				require.NotContains(t, se.Scope, "org/gone/")
			}
			if tc.store {
				require.True(t, store.has("org/gone", derivationSources), "nothing is pruned on a listing that proves nothing")
			}
		})
	}
}

// A repository whose read never completed has no stored derivation, and is
// still remembered as listed, so its departure is noticed.
func TestRepositoryNeverReadInFullIsStillNoticedLeaving(t *testing.T) {
	unread := newDerivationRepo("tree-u")
	unread.truncated = true
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/unread": unread})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())
	require.False(t, store.has("org/unread", derivationSources))
	require.NotEmpty(t, declaredRows(first, "org/unread"))

	estate.edit(func(repos map[string]*derivationRepo) { delete(repos, "org/unread") })
	second := derivationSync(t, estate, store, cfg, derivationState())

	require.Equal(t, idsOf(declaredRows(first, "org/unread")), retiredBy(first.Assets, second))
}

// A secondary rate limit that outlasts the retry budget leaves the repository
// unread: unknown coverage, nothing retired.
func TestExhaustedSecondaryLimitLeavesTheRepositoryIncompleteNotEmpty(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1"), "org/other": newDerivationRepo("tree-o")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())

	estate.edit(func(repos map[string]*derivationRepo) { repos["org/app"].secondaryLimited = true })
	second := derivationSync(t, estate, store, cfg, derivationState())

	require.Empty(t, declaredRows(second, "org/app"), "fixture: the limited repository emits nothing")
	require.Equal(t, coverageUnknown, repoCoverage(t, second, "org/app")[sourceCoverageKey])
	require.Equal(t, coverageComplete, repoCoverage(t, second, "org/other")[sourceCoverageKey])
	require.Empty(t, retiredBy(first.Assets, second))
}
