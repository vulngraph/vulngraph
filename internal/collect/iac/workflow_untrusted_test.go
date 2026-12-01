package iac

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	fullNameGuard = "github.event.pull_request.head.repo.full_name == github.repository"
	forkFlagGuard = "github.event.pull_request.head.repo.fork == false"

	testBaseCheckout = "      - uses: actions/checkout@v6\n"
	testHeadCheckout = testBaseCheckout + "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
	testRun          = "      - run: ./test.sh\n"
	testToken        = "      - uses: actions/create-github-app-token@v3\n        with:\n          app-id: 123\n          private-key: ${{ secrets.APP_KEY }}\n"
)

// parseBuildJob parses a one-job workflow. A condition is quoted so that a
// leading `!` or `${{` stays a YAML string.
func parseBuildJob(t *testing.T, top, jobIf string, steps ...string) WorkflowSupplyChain {
	t.Helper()
	source := top + "jobs:\n  build:\n"
	if jobIf != "" {
		source += "    if: " + strconv.Quote(jobIf) + "\n"
	}
	out, err := ParseWorkflowSupplyChain("ci.yml", []byte(source+"    steps:\n"+strings.Join(steps, "")), "org/public")
	require.NoError(t, err)
	return out
}

func stepIf(step, condition string) string {
	first, rest, _ := strings.Cut(step, "\n")
	return first + "\n        if: " + strconv.Quote(condition) + "\n" + rest
}

func TestSameRepositoryGuard(t *testing.T) {
	nested := strings.Repeat("(", guardMaxDepth+2) + fullNameGuard + strings.Repeat(")", guardMaxDepth+2)
	for _, tc := range []struct {
		name, expr string
		want       repositoryGuard
	}{
		{"full name", fullNameGuard, guardFullName},
		{"full name reversed", "github.repository == github.event.pull_request.head.repo.full_name", guardFullName},
		{"full name without spaces", "github.event.pull_request.head.repo.full_name==github.repository", guardFullName},
		{"full name with extra spaces", "  github.event.pull_request.head.repo.full_name  ==\tgithub.repository ", guardFullName},
		{"full name in expression braces", "${{ " + fullNameGuard + " }}", guardFullName},
		{"fork flag", forkFlagGuard, guardForkFlag},
		{"fork flag reversed", "false == github.event.pull_request.head.repo.fork", guardForkFlag},
		{"fork flag negated", "!github.event.pull_request.head.repo.fork", guardForkFlag},
		{"fork flag negated in expression braces", "${{ ! github.event.pull_request.head.repo.fork }}", guardForkFlag},
		{"conjunct on the right", "github.event_name == 'pull_request_target' && " + fullNameGuard, guardFullName},
		{"conjunct on the left", forkFlagGuard + " && github.actor != 'bot'", guardForkFlag},
		{"conjunct in expression braces", "${{ always() && " + fullNameGuard + " }}", guardFullName},
		{"full name beats fork flag", forkFlagGuard + " && " + fullNameGuard, guardFullName},
		{"parenthesised conjunct", "(" + fullNameGuard + ") && success()", guardFullName},
		{"parenthesised conjunction", "((" + fullNameGuard + " && success()))", guardFullName},
		{"conjunct beside a parenthesised alternative", fullNameGuard + " && (github.actor == 'a' || github.actor == 'b')", guardFullName},
		{"operator inside a string", fullNameGuard + " && github.event.label.name == 'a || b'", guardFullName},

		{"alternative", fullNameGuard + " || github.actor == 'dependabot[bot]'", guardNone},
		{"alternative after a conjunction", fullNameGuard + " && success() || github.actor == 'bot'", guardNone},
		{"inside a parenthesised alternative", "success() && (" + fullNameGuard + " || github.actor == 'bot')", guardNone},
		{"negated group", "!(github.event.pull_request.head.repo.fork)", guardNone},
		{"inside a function call", "contains(" + fullNameGuard + ", 'x')", guardNone},
		{"nesting deeper than followed", nested, guardNone},
		{"unbalanced parentheses", "((" + fullNameGuard + ") && success()", guardNone},
		{"unterminated string", fullNameGuard + " && github.actor == 'bot", guardNone},
		{"two expression blocks", "${{ " + fullNameGuard + " }} && ${{ success() }}", guardNone},
		{"different repository test", "github.event.pull_request.head.repo.full_name != github.repository", guardNone},
		{"fork is true", "github.event.pull_request.head.repo.fork == true", guardNone},
		{"base repository", "github.event.pull_request.base.repo.full_name == github.repository", guardNone},
		{"actor", "github.actor == 'octocat'", guardNone},
		{"triggering actor", "github.triggering_actor == github.repository_owner", guardNone},
		{"author association", "github.event.pull_request.author_association == 'MEMBER'", guardNone},
		{"empty", "", guardNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, sameRepositoryGuard(tc.expr))
		})
	}
}

func TestWorkflowTriggerPrivilege(t *testing.T) {
	for _, tc := range []struct {
		on     string
		public []string
	}{
		{"pull_request_target", []string{"pull_request_target"}},
		{"issue_comment", []string{"issue_comment"}},
		{"issues", []string{"issues"}},
		{"discussion", []string{"discussion"}},
		{"discussion_comment", []string{"discussion_comment"}},
		{"workflow_run", []string{"workflow_run"}},
		{"pull_request", nil},
		{"pull_request_review", nil},
		{"pull_request_review_comment", nil},
		{"repository_dispatch", nil},
		{"workflow_dispatch", nil},
		{"push", nil},
		{"schedule", nil},
		{"merge_group", nil},
		{"workflow_call", nil},
		{"release", nil},
		{"[pull_request, pull_request_target]", []string{"pull_request_target"}},
		{"[push, issues, discussion]", []string{"discussion", "issues"}},
		{"\n  pull_request:\n  workflow_run:\n    workflows: [CI]", []string{"workflow_run"}},
	} {
		t.Run(tc.on, func(t *testing.T) {
			out := parseBuildJob(t, "on: "+tc.on+"\n", "", testToken)
			require.Equal(t, tc.public, out.PublicInputTriggers)
			require.Equal(t, tc.public != nil, out.Tokens[0].PublicInput)
		})
	}
}

func TestWorkflowUntrustedCheckout(t *testing.T) {
	checkout := func(input string) string { return testBaseCheckout + "        with:\n          " + input + "\n" }
	for _, tc := range []struct {
		name  string
		steps []string
		want  *WorkflowUntrusted
	}{
		{"head sha", []string{testHeadCheckout, testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout ref: github.event.pull_request.head."}},
		{"trusted checkout does not clear an earlier head checkout", []string{testHeadCheckout, testBaseCheckout, testRun},
			&WorkflowUntrusted{Step: 2, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout ref: github.event.pull_request.head."}},
		{"head ref", []string{checkout("ref: ${{ github.event.pull_request.head.ref }}"), testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout ref: github.event.pull_request.head."}},
		{"github.head_ref", []string{checkout("ref: ${{ github.head_ref }}"), testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout ref: github.head_ref"}},
		{"merge ref", []string{checkout("ref: refs/pull/${{ github.event.number }}/merge"), testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout ref: refs/pull/"}},
		{"workflow_run head sha", []string{checkout("ref: ${{ github.event.workflow_run.head_sha }}"), testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout ref: github.event.workflow_run.head_sha"}},
		{"workflow_run head branch", []string{checkout("ref: ${{ github.event.workflow_run.head_branch }}"), testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout ref: github.event.workflow_run.head_branch"}},
		{"pull request head repository", []string{checkout("repository: ${{ github.event.pull_request.head.repo.full_name }}"), testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout repository: github.event.pull_request.head.repo."}},
		{"workflow_run head repository", []string{checkout("repository: ${{ github.event.workflow_run.head_repository.full_name }}"), testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 actions/checkout repository: github.event.workflow_run.head_repository."}},
		{"gh pr checkout", []string{testBaseCheckout, "      - run: gh  pr checkout 7\n", testRun},
			&WorkflowUntrusted{Step: 2, Reason: "run_after_checkout", Evidence: "step 1 run: gh pr checkout"}},
		{"git fetch of the pull ref", []string{"      - run: git fetch origin pull/1/head\n", testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 run: git fetch pull/"}},
		{"git fetch continued over two lines", []string{"      - run: |\n          git fetch origin \\\n            +refs/pull/1/merge\n", testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 run: git fetch pull/"}},
		{"git checkout of the head sha", []string{"      - run: git checkout ${{ github.event.pull_request.head.sha }}\n", testRun},
			&WorkflowUntrusted{Step: 1, Reason: "run_after_checkout", Evidence: "step 0 run: git checkout github.event.pull_request.head."}},
		{"git checkout of an interpolated head ref is already an injection", []string{"      - run: git checkout ${{ github.head_ref }}\n", testRun},
			&WorkflowUntrusted{Step: 0, Reason: "script_injection", Evidence: "run: github.head_ref"}},
		{"local action after head checkout", []string{testHeadCheckout, "      - uses: ./.github/actions/build\n"},
			&WorkflowUntrusted{Step: 1, Reason: "local_action_after_checkout", Evidence: "step 0 actions/checkout ref: github.event.pull_request.head."}},

		{"default checkout is the base", []string{testBaseCheckout, testRun}, nil},
		{"literal ref", []string{checkout("ref: main"), testRun}, nil},
		{"other repository", []string{checkout("repository: org/tools"), testRun}, nil},
		{"third-party action after head checkout", []string{testHeadCheckout, "      - uses: actions/setup-node@v4\n"}, nil},
		{"fetch with nothing after it", []string{testBaseCheckout, "      - run: gh pr checkout 7\n"}, nil},
		{"fetch and pull ref in different commands", []string{"      - run: git fetch origin && echo pull/1\n", testRun}, nil},
		{"disabled head checkout", []string{stepIf(testHeadCheckout, "false"), testRun}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := parseBuildJob(t, "on: pull_request_target\n", "", append(tc.steps, testToken)...)
			require.Equal(t, tc.want, out.Tokens[0].Untrusted)
			require.Equal(t, tc.want != nil, out.Tokens[0].UntrustedExecution)
		})
	}
}

func TestUntrustedCheckoutInRunStep(t *testing.T) {
	for _, tc := range []struct{ run, want string }{
		{"gh pr checkout 7", "run: gh pr checkout"},
		{"npm ci && gh pr checkout 7", "run: gh pr checkout"},
		{"git fetch origin pull/7/head:pr", "run: git fetch pull/"},
		{"git fetch origin '+refs/pull/*/merge:refs/remotes/pull/*/merge'", "run: git fetch pull/"},
		{"git checkout ${{ github.head_ref }}", "run: git checkout github.head_ref"},
		{"git checkout ${{ github.event.pull_request.head.sha }}", "run: git checkout github.event.pull_request.head."},
		{"git fetch origin main; ls pull/", ""},
		{"git checkout main\necho ${{ github.event.pull_request.head.sha }}", ""},
		{"gh pr view 7", ""},
		{"", ""},
	} {
		t.Run(tc.run, func(t *testing.T) {
			require.Equal(t, tc.want, untrustedCheckout(supplyStep{Run: tc.run}))
		})
	}
}

func TestWorkflowScriptInjectionContexts(t *testing.T) {
	for _, tc := range []struct{ expression, context string }{
		{"github.event.issue.title", "github.event.issue.title"},
		{"github.event.issue.body", "github.event.issue.body"},
		{"github.event.pull_request.title", "github.event.pull_request.title"},
		{"github.event.pull_request.body", "github.event.pull_request.body"},
		{"github.event.comment.body", "github.event.comment.body"},
		{"github.event.review.body", "github.event.review.body"},
		{"github.event.review_comment.body", "github.event.review_comment.body"},
		{"github.event.discussion.title", "github.event.discussion.title"},
		{"github.event.discussion.body", "github.event.discussion.body"},
		{"github.event.pull_request.head.ref", "github.event.pull_request.head.ref"},
		{"github.event.pull_request.head.label", "github.event.pull_request.head.label"},
		{"github.event.pull_request.head.repo.default_branch", "github.event.pull_request.head.repo.default_branch"},
		{"github.head_ref", "github.head_ref"},
		{"github.event.head_commit.message", "github.event.head_commit.message"},
		{"github.event.head_commit.author.name", "github.event.head_commit.author.name"},
		{"github.event.head_commit.author.email", "github.event.head_commit.author.email"},
		{"github.event.commits[0].message", "github.event.commits"},
		{"github.event.commits[0].author.name", "github.event.commits"},
		{"join(github.event.commits.*.author.email)", "github.event.commits"},
		{"github.event.pages[0].page_name", "github.event.pages"},
		{"github.event.workflow_run.head_branch", "github.event.workflow_run.head_branch"},
		{"github.event.workflow_run.head_commit.message", "github.event.workflow_run.head_commit.message"},
		{"format('{0}', github.event.comment.body)", "github.event.comment.body"},

		{"github.event.client_payload.command", ""},
		{"github.event.pull_request.number", ""},
		{"github.event.pull_request.head.sha", ""},
		{"github.event.commits[0].id", ""},
		{"github.event.pages[0].html_url", ""},
		{"github.sha", ""},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			var want *WorkflowUntrusted
			if tc.context != "" {
				want = &WorkflowUntrusted{Step: 0, Reason: "script_injection", Evidence: "run: " + tc.context}
			}
			out := parseBuildJob(t, "on: issue_comment\n", "", "      - run: echo \"${{ "+tc.expression+" }}\"\n", testToken)
			require.Equal(t, want, out.Tokens[0].Untrusted)
		})
	}

	for _, tc := range []struct {
		name, step string
		want       *WorkflowUntrusted
	}{
		{"github-script script", "      - uses: actions/github-script@v7\n        with:\n          script: console.log(\"${{ github.event.issue.title }}\")\n",
			&WorkflowUntrusted{Step: 0, Reason: "script_injection", Evidence: "actions/github-script script: github.event.issue.title"}},
		{"github-script reading the context object", "      - uses: actions/github-script@v7\n        with:\n          script: console.log(context.payload.issue.title)\n", nil},
		{"env indirection", "      - run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n", nil},
		{"other action input", "      - uses: org/notify@v1\n        with:\n          message: ${{ github.event.issue.title }}\n", nil},
		{"context named outside an expression", "      - run: echo github.event.issue.title\n", nil},
		{"disabled step", stepIf("      - run: echo \"${{ github.event.issue.title }}\"\n", "false"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := parseBuildJob(t, "on: issue_comment\n", "", tc.step, testToken)
			require.Equal(t, tc.want, out.Tokens[0].Untrusted)
		})
	}
}

// The guard counts where the untrusted code runs. A guard that covers only the
// credential step is recorded on that step and leaves the job untrusted.
func TestWorkflowSameRepositoryGuardPlacement(t *testing.T) {
	for _, tc := range []struct {
		name, on, jobIf string
		steps           []string
		condition       string
		untrusted       bool
	}{
		{"job", "pull_request_target", fullNameGuard, []string{testHeadCheckout, testRun, testToken}, "same_repository", false},
		{"job with other terms", "pull_request_target", "${{ github.event.action != 'closed' && " + fullNameGuard + " }}", []string{testHeadCheckout, testRun, testToken}, "same_repository", false},
		{"run step", "pull_request_target", "", []string{testHeadCheckout, stepIf(testRun, fullNameGuard), testToken}, "unconditional", false},
		{"checkout step", "pull_request_target", "", []string{stepIf(testHeadCheckout, fullNameGuard), testRun, testToken}, "unconditional", false},
		{"one of two run steps", "pull_request_target", "", []string{testHeadCheckout, stepIf(testRun, fullNameGuard), testRun, testToken}, "unconditional", true},
		{"credential step only", "pull_request_target", "", []string{testHeadCheckout, testRun, stepIf(testToken, fullNameGuard)}, "same_repository", true},
		{"alternative", "pull_request_target", fullNameGuard + " || github.actor == 'bot'", []string{testHeadCheckout, testRun, testToken}, "conditional", true},
		{"actor", "pull_request_target", "github.actor == 'octocat'", []string{testHeadCheckout, testRun, testToken}, "conditional", true},
		{"fork flag on pull_request_target", "pull_request_target", forkFlagGuard, []string{testHeadCheckout, testRun, testToken}, "same_repository", false},
		{"negated fork flag beside pull_request", "[pull_request, pull_request_target]", "!github.event.pull_request.head.repo.fork", []string{testHeadCheckout, testRun, testToken}, "same_repository", false},
		{"fork flag is null on issue_comment", "issue_comment", forkFlagGuard, []string{testHeadCheckout, testRun, testToken}, "conditional", true},
		{"fork flag beside workflow_run", "[pull_request_target, workflow_run]", forkFlagGuard, []string{testHeadCheckout, testRun, testToken}, "conditional", true},
		{"full name on issue_comment", "issue_comment", fullNameGuard, []string{testHeadCheckout, testRun, testToken}, "same_repository", false},
		{"disabled wins", "pull_request_target", fullNameGuard, []string{testHeadCheckout, testRun, stepIf(testToken, "false")}, "disabled", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := parseBuildJob(t, "on: "+tc.on+"\n", tc.jobIf, tc.steps...)
			require.Equal(t, tc.condition, out.Tokens[0].Condition)
			require.Equal(t, tc.untrusted, out.Tokens[0].UntrustedExecution)
		})
	}
}

func TestWorkflowCloudOIDCGrant(t *testing.T) {
	const (
		aws   = "      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n          role-to-assume: arn:aws:iam::123456789012:role/deploy\n"
		gcp   = "      - uses: google-github-actions/auth@v3\n        with:\n          service_account: deploy@project.iam.gserviceaccount.com\n"
		azure = "      - uses: azure/login@v2\n        with:\n          client-id: 11111111-1111-1111-1111-111111111111\n          tenant-id: 22222222-2222-2222-2222-222222222222\n"
	)
	for _, tc := range []struct {
		name, top, job, step, oidc string
		federated                  bool
	}{
		{"job grant", "", "    permissions:\n      id-token: write\n", aws, "requested", true},
		{"workflow grant", "permissions:\n  id-token: write\n", "", aws, "requested", true},
		{"job block overrides the workflow grant", "permissions:\n  id-token: write\n", "    permissions: {}\n", aws, "not_granted", true},
		{"job grant overrides a workflow block", "permissions: read-all\n", "    permissions:\n      id-token: write\n", aws, "requested", true},
		{"no block", "", "", aws, "not_granted", true},
		{"write-all", "permissions: write-all\n", "", aws, "requested", true},
		{"read-all", "permissions: read-all\n", "", aws, "not_granted", true},
		{"block without id-token", "", "    permissions:\n      contents: write\n", aws, "not_granted", true},
		{"id-token read", "", "    permissions:\n      id-token: read\n", aws, "not_granted", true},
		{"id-token none", "", "    permissions:\n      id-token: none\n", aws, "not_granted", true},
		{"unrecognised block", "permissions: [id-token]\n", "", aws, "unknown", true},
		{"unrecognised level", "", "    permissions:\n      id-token: ${{ inputs.level }}\n", aws, "unknown", true},
		{"aws static keys", "", "", aws + "          aws-access-key-id: ${{ secrets.ID }}\n          aws-secret-access-key: ${{ secrets.KEY }}\n", "not_granted", false},
		{"gcp workload identity", "", "", gcp + "          workload_identity_provider: projects/1/locations/global/workloadIdentityPools/p/providers/g\n", "not_granted", true},
		{"gcp key file", "", "", gcp + "          credentials_json: ${{ secrets.GCP }}\n", "not_granted", false},
		{"azure federated", "", "    permissions:\n      id-token: write\n", azure, "requested", true},
		{"azure creds", "", "", azure + "          creds: ${{ secrets.AZURE }}\n", "not_granted", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := ParseWorkflowSupplyChain("ci.yml", []byte("on: pull_request_target\n"+tc.top+"jobs:\n  build:\n"+tc.job+"    steps:\n"+tc.step), "org/public")
			require.NoError(t, err)
			require.Len(t, out.Cloud, 1)
			require.True(t, out.Cloud[0].Resolved)
			require.Equal(t, tc.oidc, out.Cloud[0].OIDC)
			require.Equal(t, tc.federated, out.Cloud[0].Federated)
		})
	}
}
