package github

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
)

const (
	federatedTokenStep = "      - uses: actions/create-github-app-token@v3\n        with:\n          client-id: Iv1.abc\n          owner: org\n"
	ciPath             = ".github/workflows/ci.yml"
)

// Workflow asset IDs key every token, reference and finding of a workflow. Lint
// and the federated flag are computed beside the parsed declarations, so a
// workflow that did not change keeps its ID. The golden IDs were produced by
// the digest of the parsed JSON before lint existed.
func TestWorkflowIDIsStableAcrossLint(t *testing.T) {
	for _, tc := range []struct{ name, source, wantID string }{
		{"pull_request_target with key", workflowYAML("on: pull_request_target\n", "", headCheckoutStep, runStep, appKeyStep), "github:base:workflow:org/public:.github/workflows/ci.yml:d5a052d11362e0f7f49e2b67"},
		{"cloud login", workflowYAML("on: push\n"+idTokenWrite, "", baseCheckoutStep, awsRoleStep), "github:base:workflow:org/public:.github/workflows/ci.yml:3cd54b645185f7c93c4f7832"},
		{"federated app token", workflowYAML("on: push\n", jobIDTokenWrite, "      - uses: actions/create-github-app-token@v3\n        with:\n          client-id: Iv1.abc\n"), "github:base:workflow:org/public:.github/workflows/ci.yml:026c6aac0e1f383f558b7789"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := iac.ParseWorkflowSupplyChain(ciPath, []byte(tc.source), "org/public")
			require.NoError(t, err)
			require.NotNil(t, parsed.Lint)
			require.Equal(t, tc.wantID, workflowID("base", "org/public", parsed))
			// The snapshot round trip, which carries lint, keeps the same ID.
			var stored iac.WorkflowSupplyChain
			require.NoError(t, json.Unmarshal([]byte(jsonString(parsed)), &stored))
			require.Equal(t, tc.wantID, workflowID("base", "org/public", stored))
		})
	}
}

func lintAsset(t *testing.T, r repo, w iac.WorkflowSupplyChain, snapshot workflowSnapshot) asset.Asset {
	t.Helper()
	snapshot.Workflows = []iac.WorkflowSupplyChain{w}
	assets, _, _ := projectWorkflowVisibility("base", r, snapshot, appScopeIndex{})
	require.NotEmpty(t, assets)
	require.Equal(t, "github_workflow", assets[0].Type)
	return assets[0]
}

func parseCI(t *testing.T, source string) iac.WorkflowSupplyChain {
	t.Helper()
	w, err := iac.ParseWorkflowSupplyChain(ciPath, []byte(source), "org/public")
	require.NoError(t, err)
	return w
}

func TestWorkflowAssetCarriesLint(t *testing.T) {
	public := repo{FullName: "org/public", Visibility: "public"}
	w := parseCI(t, workflowYAML("on: pull_request_target\n", "    runs-on: self-hosted\n", headCheckoutStep, "      - uses: acme/deploy@v1\n", "      - run: echo ${{ github.event.pull_request.title }}\n"))
	a := lintAsset(t, public, w, workflowSnapshot{Coverage: "complete"})
	m := a.Metadata
	require.Equal(t, "complete", m["lint_coverage"])
	require.JSONEq(t, `["acme/deploy@v1"]`, m["lint_unpinned_actions"])
	require.Equal(t, "missing", m["lint_permissions"])
	require.Contains(t, m["lint_prt_checkout"], `"job":"build"`)
	require.Contains(t, m["lint_expression_injection"], "github.event.pull_request.title")
	require.JSONEq(t, `[]`, m["lint_fork_artifacts"])
	require.JSONEq(t, `["build"]`, m["lint_self_hosted_jobs"])
	require.Equal(t, "false", m["lint_federated_app_token"])
	require.Equal(t, "public", m["source_visibility"])

	t.Run("a clean workflow records an observed empty set", func(t *testing.T) {
		clean := parseCI(t, workflowYAML("on: push\npermissions:\n  contents: read\n", "", baseCheckoutStep, runStep))
		m := lintAsset(t, public, clean, workflowSnapshot{Coverage: "complete"}).Metadata
		require.Equal(t, "complete", m["lint_coverage"])
		require.Equal(t, "[]", m["lint_unpinned_actions"])
		require.Equal(t, "declared", m["lint_permissions"])
	})
	t.Run("unknown repository visibility is not written", func(t *testing.T) {
		m := lintAsset(t, repo{FullName: "org/public"}, w, workflowSnapshot{Coverage: "complete"}).Metadata
		require.NotContains(t, m, "source_visibility")
	})
	t.Run("federated workflow", func(t *testing.T) {
		fed := parseCI(t, workflowYAML("on: push\n", jobIDTokenWrite, federatedTokenStep))
		require.Equal(t, "true", lintAsset(t, public, fed, workflowSnapshot{Coverage: "complete"}).Metadata["lint_federated_app_token"])
	})
}

func TestCarriedOverWorkflowHasUnknownLint(t *testing.T) {
	public := repo{FullName: "org/public", Visibility: "public"}
	linted := parseCI(t, workflowYAML("on: push\n", "", baseCheckoutStep, "      - uses: acme/deploy@v1\n"))
	legacy := linted
	legacy.Lint = nil

	for _, tc := range []struct {
		name     string
		w        iac.WorkflowSupplyChain
		snapshot workflowSnapshot
	}{
		{"snapshot predating lint", legacy, workflowSnapshot{Coverage: "complete"}},
		{"carried over from an incomplete read", linted, workflowSnapshot{Coverage: "unknown", parsed: map[string]bool{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := lintAsset(t, public, tc.w, tc.snapshot).Metadata
			require.Equal(t, "unknown", m["lint_coverage"])
			for key := range m {
				if key != "lint_coverage" {
					require.NotContains(t, key, "lint_", "no lint key may be written without an observation")
				}
			}
		})
	}
	t.Run("a file read in an otherwise incomplete sweep is observed", func(t *testing.T) {
		m := lintAsset(t, public, linted, workflowSnapshot{Coverage: "unknown", parsed: map[string]bool{ciPath: true}}).Metadata
		require.Equal(t, "complete", m["lint_coverage"])
	})
}

func TestPriorSnapshotWithoutLintCarriesOverAsUnknown(t *testing.T) {
	legacy := parseCI(t, workflowYAML("on: push\n", "", baseCheckoutStep))
	legacy.Lint = nil
	prior := map[string]map[string]string{"org/public": {"workflow_snapshot": jsonString(workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{legacy}})}}
	c := New()
	c.workflowTree = func(context.Context, string, string, repo) ([]string, bool) { return nil, false }
	inventory := c.collectWorkflowVisibility(t.Context(), "", "", []repo{{FullName: "org/public", Visibility: "public", DefaultBranch: "main"}}, prior, appInventory{})
	require.False(t, inventory.Complete)
	require.Equal(t, "unknown", inventory.Assets[0].Metadata["lint_coverage"])
	require.NotContains(t, inventory.Assets[0].Metadata, "lint_unpinned_actions")
}

func TestFederatedAppTokenRaisesThePublicInputFinding(t *testing.T) {
	const publicInputCheck = "github-app-public-input-private-access"
	repos := []repo{{FullName: "org/public", Visibility: "public"}, {FullName: "org/private", Visibility: "private"}}
	snapshot := appSnapshot{
		Apps:          []appIdentity{{ID: 123, ClientID: "Iv1.abc"}},
		Installations: []appInstallation{observedInstallation(1, 123, "org", "org/public", "org/private")},
	}
	idx := newAppScopeIndex(snapshot, repos)
	for _, tc := range []struct {
		name, source string
		want         string
	}{
		{"federated, untrusted checkout", workflowYAML("on: pull_request_target\n", jobIDTokenWrite, headCheckoutStep, runStep, federatedTokenStep), "github_app_oidc_exchange"},
		{"no id-token write is not federated", workflowYAML("on: pull_request_target\n", "", headCheckoutStep, runStep, federatedTokenStep), "github_app_installation_token"},
		{"federated, no untrusted execution", workflowYAML("on: pull_request_target\n", jobIDTokenWrite, baseCheckoutStep, federatedTokenStep), ""},
		{"federated, trusted trigger", workflowYAML("on: push\n", jobIDTokenWrite, headCheckoutStep, runStep, federatedTokenStep), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, findings := projectWorkflowVisibility("base", repos[0], workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{parseCI(t, tc.source)}}, idx)
			got := ""
			for _, f := range findings {
				if f.CheckID == publicInputCheck {
					got = f.Metadata["credential"]
					require.Equal(t, tc.want == "github_app_oidc_exchange", f.Metadata["federated"] == "true")
				}
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestUnknownRunnerOmitsTheSelfHostedAnswer(t *testing.T) {
	public := repo{FullName: "org/public", Visibility: "public"}
	for _, tc := range []struct {
		name, runsOn string
		wantSelf     string
		wantUnknown  string
	}{
		{"hosted is an observed empty set", "ubuntu-latest", "[]", "[]"},
		{"self-hosted", "self-hosted", `["build"]`, "[]"},
		{"custom label is unknown, not clean", "[linux, gpu-box]", "", `["build"]`},
		{"runner group is unknown, not clean", "{group: ci}", "", `["build"]`},
		{"expression is unknown, not clean", "${{ matrix.r }}", "", `["build"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := parseCI(t, workflowYAML("on: push\n", "    runs-on: "+tc.runsOn+"\n", runStep))
			m := lintAsset(t, public, w, workflowSnapshot{Coverage: "complete"}).Metadata
			require.Equal(t, "complete", m["lint_coverage"])
			require.JSONEq(t, tc.wantUnknown, m["lint_runner_unknown_jobs"])
			if tc.wantSelf == "" {
				require.NotContains(t, m, "lint_self_hosted_jobs")
				return
			}
			require.JSONEq(t, tc.wantSelf, m["lint_self_hosted_jobs"])
		})
	}
	t.Run("a known self-hosted job still reports beside an unknown one", func(t *testing.T) {
		w := parseCI(t, "on: push\njobs:\n  a:\n    runs-on: self-hosted\n    steps:\n      - run: x\n  b:\n    runs-on: ${{ matrix.r }}\n    steps:\n      - run: x\n")
		m := lintAsset(t, public, w, workflowSnapshot{Coverage: "complete"}).Metadata
		require.JSONEq(t, `["a"]`, m["lint_self_hosted_jobs"])
		require.JSONEq(t, `["b"]`, m["lint_runner_unknown_jobs"])
	})
}

func TestArchivedRepositoryWorkflowLintIsUnknown(t *testing.T) {
	c := New()
	c.workflowTree = func(context.Context, string, string, repo) ([]string, bool) {
		t.Fatal("an archived repository is not read")
		return nil, false
	}
	archived := repo{FullName: "org/public", Visibility: "public", DefaultBranch: "main", Archived: true}
	prior := map[string]map[string]string{"org/public": {"workflow_snapshot": jsonString(workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{parseCI(t, workflowYAML("on: push\n", "", runStep))}})}}
	inventory := c.collectWorkflowVisibility(t.Context(), "", "", []repo{archived}, prior, appInventory{})
	require.NotEmpty(t, inventory.Assets)
	for _, a := range inventory.Assets {
		if a.Type == "github_workflow" {
			require.Equal(t, "unknown", a.Metadata["lint_coverage"])
			require.NotContains(t, a.Metadata, "lint_unpinned_actions")
		}
	}
}

func TestPinnedActionWithVersionCommentIsNotListed(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef01234567"
	w := parseCI(t, workflowYAML("on: push\n", "", "      - uses: acme/deploy@"+sha+" # v1.2.3\n"))
	m := lintAsset(t, repo{FullName: "org/public", Visibility: "public"}, w, workflowSnapshot{Coverage: "complete"}).Metadata
	require.Equal(t, "[]", m["lint_unpinned_actions"])
}

func TestDisabledFederatedStepIsNotFederated(t *testing.T) {
	step := "      - uses: actions/create-github-app-token@v3\n        if: false\n        with:\n          client-id: Iv1.abc\n"
	w := parseCI(t, workflowYAML("on: push\n", jobIDTokenWrite, step))
	m := lintAsset(t, repo{FullName: "org/public", Visibility: "public"}, w, workflowSnapshot{Coverage: "complete"}).Metadata
	require.Equal(t, "false", m["lint_federated_app_token"])
}
