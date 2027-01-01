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
		{"full sha with a trailing version comment", "acme/deploy@" + sha40 + " # v1", nil},
		{"upper-case sha", "acme/deploy@" + strings.ToUpper(sha40), nil},
		{"github-owned action", "actions/checkout@v4", nil},
		{"github org action", "github/codeql-action/init@v3", nil},
		{"local action", "./.github/actions/build", nil},
		{"docker reference", "docker://alpine:3.19", []string{"docker://alpine:3.19"}},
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

func TestLintRunnerKinds(t *testing.T) {
	for _, tc := range []struct {
		name, runsOn  string
		self, unknown []string
	}{
		{"label", "self-hosted", []string{"build"}, nil},
		{"list", "[self-hosted, linux, x64]", []string{"build"}, nil},
		{"mixed case", "Self-Hosted", []string{"build"}, nil},
		{"map labels", "{group: ci, labels: [self-hosted]}", []string{"build"}, nil},
		{"hosted", "ubuntu-latest", nil, nil},
		{"hosted list", "[ubuntu-22.04]", nil, nil},
		{"windows and macos", "windows-2022", nil, nil},
		{"hosted arm and macos variants", "[ubuntu-24.04-arm]", nil, nil},
		{"hosted macos large", "macos-14-large", nil, nil},
		{"org-named larger runner", "ubuntu-latest-8-cores", nil, []string{"build"}},
		{"custom ubuntu label", "ubuntu-gpu", nil, []string{"build"}},
		{"nonexistent arm label", "ubuntu-latest-arm", nil, []string{"build"}},
		{"nonexistent intel label", "macos-latest-intel", nil, []string{"build"}},
		{"nonexistent ubuntu version", "ubuntu-99.99", nil, []string{"build"}},
		{"nonexistent windows year", "windows-0000", nil, []string{"build"}},
		{"hosted macos intel", "macos-15-intel", nil, nil},
		{"hosted windows year", "windows-2025", nil, nil},
		{"custom ubuntu suffix", "ubuntu-custom", nil, []string{"build"}},
		{"custom windows label", "windows-mybox", nil, []string{"build"}},
		{"custom macos label", "macos-builder", nil, []string{"build"}},
		{"map form is unknown", "{labels: ubuntu-latest}", nil, []string{"build"}},
		{"runner group", "{group: larger-runners}", nil, []string{"build"}},
		{"custom labels", "[linux, gpu-box]", nil, []string{"build"}},
		{"custom label with hosted one", "[ubuntu-latest, gpu-box]", nil, []string{"build"}},
		{"expression", "${{ matrix.r }}", nil, []string{"build"}},
		{"expression with hosted label", "${{ matrix.os }}-latest", nil, []string{"build"}},
		{"single custom label", "gpu-box", nil, []string{"build"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "on: push\njobs:\n  build:\n    runs-on: " + tc.runsOn + "\n" + steps("      - run: echo\n")
			lint := lintOf(t, source)
			require.Equal(t, tc.self, lint.SelfHostedJobs)
			require.Equal(t, tc.unknown, lint.RunnerUnknownJobs)
		})
	}
	t.Run("missing runs-on is unknown", func(t *testing.T) {
		require.Equal(t, []string{"build"}, lintOf(t, "on: push\njobs:\n  build:\n"+steps("      - run: echo\n")).RunnerUnknownJobs)
	})
	t.Run("remote reusable workflow call has unknown runners", func(t *testing.T) {
		lint := lintOf(t, "on: push\njobs:\n  call:\n    uses: acme/ci/.github/workflows/x.yml@"+sha40+"\n")
		require.Equal(t, []string{"call"}, lint.RunnerUnknownJobs)
		require.Empty(t, lint.SelfHostedJobs)
	})
	t.Run("local reusable workflow call has no runner", func(t *testing.T) {
		lint := lintOf(t, "on: push\njobs:\n  call:\n    uses: ./.github/workflows/x.yml\n")
		require.Empty(t, lint.RunnerUnknownJobs)
		require.Empty(t, lint.SelfHostedJobs)
	})
}

func TestLintForkArtifactsScriptsAndCLI(t *testing.T) {
	for _, tc := range []struct{ name, step, want string }{
		{"github-script list", "      - uses: actions/github-script@v7\n        with:\n          script: |\n            github.rest.actions.listWorkflowRunArtifacts({})\n", "actions/github-script"},
		{"github-script download", "      - uses: actions/github-script@v7\n        with:\n          script: github.rest.actions.downloadArtifact({})\n", "actions/github-script"},
		{"gh run download", "      - run: gh run download ${{ github.event.workflow_run.id }}\n", "run: gh run download"},
		{"gh run download after continuation", "      - run: |\n          echo hi\n          gh run download 1 -n out\n", "run: gh run download"},
		{"unrelated github-script", "      - uses: actions/github-script@v7\n        with:\n          script: console.log(1)\n", ""},
		{"gh run list", "      - run: gh run list\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := lintOf(t, "on: workflow_run\njobs:\n  build:\n"+steps(tc.step)).ForkArtifacts
			if tc.want == "" {
				require.Empty(t, hits)
				return
			}
			require.Len(t, hits, 1)
			require.Equal(t, tc.want, hits[0].Evidence)
		})
	}
}

func TestLintForkArtifactsSameRepositoryGuard(t *testing.T) {
	dl := "      - uses: dawidd6/action-download-artifact@v6\n"
	guard := "github.event.workflow_run.head_repository.full_name == github.repository"
	for _, tc := range []struct {
		name, job, step string
		want            int
	}{
		{"unguarded", "", dl, 1},
		{"job guard", "    if: " + guard + "\n", dl, 0},
		{"step guard with conclusion", "", dl + "        if: github.event.workflow_run.conclusion == 'success' && " + guard + "\n", 0},
		{"reversed", "    if: github.repository == github.event.workflow_run.head_repository.full_name\n", dl, 0},
		{"guard in an alternative", "    if: " + guard + " || github.actor == 'bot'\n", dl, 1},
		{"only a conclusion check", "    if: github.event.workflow_run.conclusion == 'success'\n", dl, 1},
		{"different repository comparison", "    if: github.event.workflow_run.head_repository.full_name == 'org/other'\n", dl, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "on: workflow_run\njobs:\n  build:\n" + tc.job + steps(tc.step)
			require.Len(t, lintOf(t, source).ForkArtifacts, tc.want)
		})
	}
}

func TestLintInjectionContextsAndSpelling(t *testing.T) {
	for _, tc := range []struct{ name, step, evidence string }{
		{"workflow_run display title", "      - run: echo ${{ github.event.workflow_run.display_title }}\n", "run: github.event.workflow_run.display_title"},
		{"workflow_run head author", "      - run: echo ${{ github.event.workflow_run.head_commit.author.email }}\n", "run: github.event.workflow_run.head_commit.author."},
		{"workflow_run pull requests", "      - run: echo ${{ github.event.workflow_run.pull_requests[0].head.ref }}\n", "run: github.event.workflow_run.pull_requests"},
		{"bracket indexing", "      - run: echo \"${{ github.event['issue']['title'] }}\"\n", "run: github.event.issue.title"},
		{"double-quoted bracket indexing", "      - run: echo ${{ github.event[\"issue\"][ \"body\" ] }}\n", "run: github.event.issue.body"},
		{"github-script", "      - uses: actions/github-script@v7\n        with:\n          script: console.log(\"${{ github.event.issue.title }}\")\n", "actions/github-script script: github.event.issue.title"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := lintOf(t, "on: issues\njobs:\n  build:\n"+steps(tc.step)).ExpressionInjection
			require.Len(t, hits, 1)
			require.Equal(t, tc.evidence, hits[0].Evidence)
		})
	}
	for _, tc := range []struct{ name, step string }{
		{"bracket access of a safe context", "      - run: echo ${{ github.event['repository']['name'] }}\n"},
		{"github-script with env indirection", "      - uses: actions/github-script@v7\n        env:\n          T: ${{ github.event.issue.title }}\n        with:\n          script: console.log(process.env.T)\n"},
		{"workflow_run id", "      - run: echo ${{ github.event.workflow_run.id }}\n"},
	} {
		t.Run("negative "+tc.name, func(t *testing.T) {
			require.Empty(t, lintOf(t, "on: issues\njobs:\n  build:\n"+steps(tc.step)).ExpressionInjection)
		})
	}
}

func TestMergeCommitSHACheckoutIsUntrusted(t *testing.T) {
	merge := "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.merge_commit_sha }}\n"
	lint := lintOf(t, "on: pull_request_target\njobs:\n  build:\n"+steps(merge))
	require.Len(t, lint.PullRequestTargetCheckout, 1)
	require.Equal(t, "actions/checkout ref: github.event.pull_request.merge_commit_sha", lint.PullRequestTargetCheckout[0].Evidence)
	out, err := ParseWorkflowSupplyChain("ci.yml", []byte("on: pull_request_target\njobs:\n  build:\n"+steps(merge, testRun, testToken)), "org/public")
	require.NoError(t, err)
	require.True(t, out.Tokens[0].UntrustedExecution)
	require.Equal(t, "run_after_checkout", out.Tokens[0].Untrusted.Reason)
}

func TestLintWorkflowWriteAllNeedsAnInheritingJob(t *testing.T) {
	job := func(id, extra string) string {
		return "  " + id + ":\n    runs-on: ubuntu-latest\n" + extra + steps("      - run: echo\n")
	}
	for _, tc := range []struct{ name, source, want string }{
		{"inherited by a job", "on: push\npermissions: write-all\njobs:\n" + job("a", ""), LintPermissionsWriteAll},
		{"inherited by one of two", "on: push\npermissions: write-all\njobs:\n" + job("a", "    permissions: {contents: read}\n") + job("b", ""), LintPermissionsWriteAll},
		{"every job overrides", "on: push\npermissions: write-all\njobs:\n" + job("a", "    permissions: {contents: read}\n"), LintPermissionsDeclared},
		{"job-level write-all stays", "on: push\npermissions: read-all\njobs:\n" + job("a", "    permissions: write-all\n"), LintPermissionsWriteAll},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, lintOf(t, tc.source).Permissions) })
	}
}

func TestFederatedIgnoresDisabledSteps(t *testing.T) {
	step := func(cond string) string {
		return "      - uses: actions/create-github-app-token@v3\n" + cond + "        with:\n          client-id: Iv1.abc123\n"
	}
	job := "    permissions:\n      id-token: write\n"
	for _, tc := range []struct {
		name, cond string
		want       bool
	}{{"enabled", "", true}, {"disabled", "        if: false\n", false}, {"conditional", "        if: github.ref == 'refs/heads/main'\n", true}} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := ParseWorkflowSupplyChain("ci.yml", []byte("on: push\njobs:\n  build:\n    runs-on: x\n"+job+steps(step(tc.cond))), "org/public")
			require.NoError(t, err)
			require.Equal(t, tc.want, out.Federated())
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

func TestWorkflowRunPullRequestsContext(t *testing.T) {
	for _, tc := range []struct {
		name, expr string
		want       bool
	}{
		{"head ref", "github.event.workflow_run.pull_requests[0].head.ref", true},
		{"head label", "github.event.workflow_run.pull_requests[0].head.label", true},
		{"bracket spelling", "github.event.workflow_run['pull_requests'][0]['head']['ref']", true},
		{"number is an integer", "github.event.workflow_run.pull_requests[0].number", false},
		{"id is an integer", "github.event.workflow_run.pull_requests[0].id", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := lintOf(t, "on: workflow_run\njobs:\n  build:\n"+steps("      - run: echo ${{ "+tc.expr+" }}\n")).ExpressionInjection
			require.Equal(t, tc.want, len(hits) == 1)
		})
	}
}

func TestUntrustedCheckoutSpellings(t *testing.T) {
	for _, tc := range []struct {
		name, step string
		want       bool
	}{
		{"bracket ref", "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event['pull_request']['head']['sha'] }}\n", true},
		{"bracket repository", "      - uses: actions/checkout@v4\n        with:\n          repository: ${{ github.event['pull_request']['head']['repo']['full_name'] }}\n", true},
		{"bracket base ref", "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event['pull_request']['base']['sha'] }}\n", false},
		{"git checkout of the merge sha", "      - run: git checkout ${{ github.event.pull_request.merge_commit_sha }}\n", true},
		{"fetch then checkout FETCH_HEAD", "      - run: git fetch origin ${{ github.head_ref }} && git checkout FETCH_HEAD\n", true},
		{"fetch of the base branch", "      - run: git fetch origin main && git checkout FETCH_HEAD\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := lintOf(t, "on: pull_request_target\njobs:\n  build:\n"+steps(tc.step)).PullRequestTargetCheckout
			require.Equal(t, tc.want, len(hits) == 1)
		})
	}
}
