package iac

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const sha40 = "0123456789abcdef0123456789abcdef01234567"

func lintOf(t *testing.T, source string) *WorkflowLint {
	t.Helper()
	out, err := ParseWorkflowSupplyChain("ci.yml", []byte(source), "org/public")
	require.NoError(t, err)
	require.NotNil(t, out.Lint)
	return out.Lint
}

func steps(parts ...string) string { return "    steps:\n" + strings.Join(parts, "") }

func TestLintUnpinnedActions(t *testing.T) {
	for _, tc := range []struct {
		name, uses string
		want       []string
	}{
		{"third-party tag", "acme/deploy@v1", []string{"acme/deploy@v1"}},
		{"third-party branch", "acme/deploy@main", []string{"acme/deploy@main"}},
		{"third-party without ref", "acme/deploy", []string{"acme/deploy"}},
		{"short sha is not a pin", "acme/deploy@0123456", []string{"acme/deploy@0123456"}},
		{"reusable workflow tag", "acme/ci/.github/workflows/build.yml@v2", []string{"acme/ci/.github/workflows/build.yml@v2"}},
		{"full sha", "acme/deploy@" + sha40, nil},
		{"upper-case sha", "acme/deploy@" + strings.ToUpper(sha40), nil},
		{"github-owned action", "actions/checkout@v4", nil},
		{"github org action", "github/codeql-action/init@v3", nil},
		{"local action", "./.github/actions/build", nil},
		{"docker reference", "docker://alpine:3.19", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n" + steps("      - uses: "+tc.uses+"\n")
			require.Equal(t, tc.want, lintOf(t, source).UnpinnedActions)
		})
	}
	t.Run("job-level reusable workflow", func(t *testing.T) {
		source := "on: push\njobs:\n  call:\n    uses: acme/ci/.github/workflows/build.yml@v2\n"
		require.Equal(t, []string{"acme/ci/.github/workflows/build.yml@v2"}, lintOf(t, source).UnpinnedActions)
	})
	t.Run("deduplicated and sorted", func(t *testing.T) {
		source := "on: push\njobs:\n  a:\n" + steps("      - uses: z/z@v1\n", "      - uses: a/a@v1\n", "      - uses: z/z@v1\n")
		require.Equal(t, []string{"a/a@v1", "z/z@v1"}, lintOf(t, source).UnpinnedActions)
	})
}

func TestLintPermissions(t *testing.T) {
	job := func(extra string) string { return "  a:\n    runs-on: x\n" + extra + steps("      - run: echo\n") }
	for _, tc := range []struct{ name, source, want string }{
		{"none anywhere", "on: push\njobs:\n" + job(""), LintPermissionsMissing},
		{"workflow level", "on: push\npermissions:\n  contents: read\njobs:\n" + job(""), LintPermissionsDeclared},
		{"empty block is declared", "on: push\npermissions: {}\njobs:\n" + job(""), LintPermissionsDeclared},
		{"read-all", "on: push\npermissions: read-all\njobs:\n" + job(""), LintPermissionsDeclared},
		{"every job declares", "on: push\njobs:\n" + job("    permissions:\n      contents: read\n"), LintPermissionsDeclared},
		{"one job without", "on: push\njobs:\n" + job("    permissions:\n      contents: read\n") + "  b:\n    runs-on: x\n" + steps("      - run: echo\n"), LintPermissionsMissing},
		{"workflow write-all", "on: push\npermissions: write-all\njobs:\n" + job(""), LintPermissionsWriteAll},
		{"job write-all", "on: push\npermissions:\n  contents: read\njobs:\n" + job("    permissions: write-all\n"), LintPermissionsWriteAll},
		{"write on one scope is not write-all", "on: push\npermissions:\n  contents: write\njobs:\n" + job(""), LintPermissionsDeclared},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, lintOf(t, tc.source).Permissions) })
	}
}

func TestLintPullRequestTargetCheckout(t *testing.T) {
	const prt = "on: pull_request_target\njobs:\n  build:\n"
	head := "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
	for _, tc := range []struct {
		name, source string
		want         []WorkflowLintHit
	}{
		{"head ref", prt + steps(head), []WorkflowLintHit{{Job: "build", Step: 0, Evidence: "actions/checkout ref: github.event.pull_request.head."}}},
		{"gh pr checkout", prt + steps("      - run: gh pr checkout ${{ github.event.number }}\n"), []WorkflowLintHit{{Job: "build", Step: 0, Evidence: "run: gh pr checkout"}}},
		{"first checkout only", prt + steps(head, head), []WorkflowLintHit{{Job: "build", Step: 0, Evidence: "actions/checkout ref: github.event.pull_request.head."}}},
		{"no checkout", prt + steps("      - run: echo hi\n"), nil},
		{"base checkout", prt + steps("      - uses: actions/checkout@v4\n"), nil},
		{"same-repository guard", prt + "    if: github.event.pull_request.head.repo.full_name == github.repository\n" + steps(head), nil},
		{"head checkout under pull_request", "on: pull_request\njobs:\n  build:\n" + steps(head), nil},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, lintOf(t, tc.source).PullRequestTargetCheckout) })
	}
}

func TestLintExpressionInjection(t *testing.T) {
	for _, tc := range []struct {
		name, step string
		want       []WorkflowLintHit
	}{
		{"issue title", "      - run: echo \"${{ github.event.issue.title }}\"\n", []WorkflowLintHit{{Job: "build", Step: 0, Evidence: "run: github.event.issue.title"}}},
		{"head ref", "      - run: git checkout ${{ github.head_ref }}\n", []WorkflowLintHit{{Job: "build", Step: 0, Evidence: "run: github.head_ref"}}},
		{"commit message", "      - run: echo '${{ github.event.head_commit.message }}'\n", []WorkflowLintHit{{Job: "build", Step: 0, Evidence: "run: github.event.head_commit.message"}}},
		{"sha is not attacker text", "      - run: echo ${{ github.sha }}\n", nil},
		{"env indirection", "      - run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n", nil},
		{"secret reference", "      - run: echo ${{ secrets.TOKEN }}\n", nil},
		{"disabled step", "      - run: echo ${{ github.event.issue.title }}\n        if: false\n", nil},
		{"outside run", "      - uses: acme/x@v1\n        with:\n          title: ${{ github.event.issue.title }}\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, lintOf(t, "on: issues\njobs:\n  build:\n"+steps(tc.step)).ExpressionInjection)
		})
	}
}

func TestLintForkArtifacts(t *testing.T) {
	for _, tc := range []struct {
		name, on, step string
		want           []WorkflowLintHit
	}{
		{"cross-run download", "workflow_run", "      - uses: actions/download-artifact@v4\n        with:\n          run-id: ${{ github.event.workflow_run.id }}\n", []WorkflowLintHit{{Job: "build", Step: 0, Evidence: "actions/download-artifact"}}},
		{"third-party downloader", "workflow_run", "      - uses: dawidd6/action-download-artifact@v6\n", []WorkflowLintHit{{Job: "build", Step: 0, Evidence: "dawidd6/action-download-artifact"}}},
		{"own-run download", "workflow_run", "      - uses: actions/download-artifact@v4\n        with:\n          name: out\n", nil},
		{"other trigger", "push", "      - uses: actions/download-artifact@v4\n        with:\n          run-id: 1\n", nil},
		{"upload is not download", "workflow_run", "      - uses: actions/upload-artifact@v4\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, lintOf(t, "on: "+tc.on+"\njobs:\n  build:\n"+steps(tc.step)).ForkArtifacts)
		})
	}
}

func TestLintSelfHosted(t *testing.T) {
	for _, tc := range []struct {
		name, runsOn string
		want         []string
	}{
		{"label", "self-hosted", []string{"build"}},
		{"list", "[self-hosted, linux, x64]", []string{"build"}},
		{"mixed case", "Self-Hosted", []string{"build"}},
		{"map labels", "{group: ci, labels: [self-hosted]}", []string{"build"}},
		{"hosted", "ubuntu-latest", nil},
		{"hosted list", "[ubuntu-latest]", nil},
		{"hosted group", "{group: larger-runners}", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "on: push\njobs:\n  build:\n    runs-on: " + tc.runsOn + "\n" + steps("      - run: echo\n")
			require.Equal(t, tc.want, lintOf(t, source).SelfHostedJobs)
		})
	}
}

func TestFederatedAppToken(t *testing.T) {
	clientOnly := "      - uses: actions/create-github-app-token@v3\n        with:\n          client-id: Iv1.abc123\n"
	withKey := clientOnly + "          private-key: ${{ secrets.APP_KEY }}\n"
	for _, tc := range []struct {
		name, top, job, step string
		want                 bool
	}{
		{"client id, job id-token", "", "    permissions:\n      id-token: write\n", clientOnly, true},
		{"client id, workflow id-token", "permissions:\n  id-token: write\n", "", clientOnly, true},
		{"expression client id", "", "    permissions:\n      id-token: write\n", "      - uses: actions/create-github-app-token@v3\n        with:\n          client-id: ${{ vars.CLIENT_ID }}\n", true},
		{"no id-token", "", "", clientOnly, false},
		{"job overrides workflow grant", "permissions:\n  id-token: write\n", "    permissions: {}\n", clientOnly, false},
		{"private key present", "", "    permissions:\n      id-token: write\n", withKey, false},
		{"no client id", "", "    permissions:\n      id-token: write\n", "      - uses: actions/create-github-app-token@v3\n        with:\n          app-id: 123\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "on: push\n" + tc.top + "jobs:\n  build:\n    runs-on: x\n" + tc.job + steps(tc.step)
			out, err := ParseWorkflowSupplyChain("ci.yml", []byte(source), "org/public")
			require.NoError(t, err)
			require.Len(t, out.Tokens, 1)
			require.Equal(t, tc.want, out.Tokens[0].Federated)
			require.Equal(t, tc.want, out.Federated())
		})
	}
}

// Lint and the federated flag are not declarations: stripping them restores
// exactly what the parser emitted before they existed.
func TestDeclarationsDropLintAndFederated(t *testing.T) {
	source := "on: push\njobs:\n  build:\n    permissions:\n      id-token: write\n" + steps("      - uses: actions/create-github-app-token@v3\n        with:\n          client-id: Iv1.abc123\n")
	out, err := ParseWorkflowSupplyChain("ci.yml", []byte(source), "org/public")
	require.NoError(t, err)
	require.True(t, out.Tokens[0].Federated)
	b, err := json.Marshal(out.Declarations())
	require.NoError(t, err)
	require.NotContains(t, string(b), "lint")
	require.NotContains(t, string(b), "federated")
	require.True(t, out.Tokens[0].Federated, "Declarations must not modify the receiver's tokens")
	require.NotNil(t, out.Lint)
}
