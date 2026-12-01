package github

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
)

const (
	keyCheck = "github-app-key-untrusted-job"
	awsCheck = "github-workflow-public-input-cloud-aws"

	sameRepositoryIf = "github.event.pull_request.head.repo.full_name == github.repository"

	baseCheckoutStep = "      - uses: actions/checkout@v6\n"
	headCheckoutStep = baseCheckoutStep + "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
	runStep          = "      - run: ./test.sh\n"
	appKeyStep       = "      - uses: actions/create-github-app-token@v3\n        with:\n          app-id: 123\n          private-key: ${{ secrets.APP_KEY }}\n"
	awsRoleStep      = "      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n          role-to-assume: arn:aws:iam::123456789012:role/deploy\n"
	awsStaticKeys    = "          aws-access-key-id: ${{ secrets.AWS_KEY_ID }}\n          aws-secret-access-key: ${{ secrets.AWS_SECRET }}\n"
	idTokenWrite     = "permissions:\n  id-token: write\n"
	jobIDTokenWrite  = "    permissions:\n      id-token: write\n"
)

// workflowYAML builds a one-job workflow: top holds the workflow-level keys,
// job the job-level keys, each already indented.
func workflowYAML(top, job string, steps ...string) string {
	return top + "jobs:\n  build:\n" + job + "    steps:\n" + strings.Join(steps, "")
}

func parsedWorkflowFindings(t *testing.T, source string) []finding.Finding {
	t.Helper()
	parsed, err := iac.ParseWorkflowSupplyChain(".github/workflows/ci.yml", []byte(source), "org/public")
	require.NoError(t, err)
	repos := []repo{{FullName: "org/public", Visibility: "public"}, {FullName: "org/private", Visibility: "private"}}
	idx := newAppScopeIndex(appSnapshot{Installations: []appInstallation{observedInstallation(1, 123, "org", "org/public", "org/private")}}, repos)
	_, _, findings := projectWorkflowVisibility("base", repos[0], workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{parsed}}, idx)
	return findings
}

func TestWorkflowPathFindingsFollowGitHubSemantics(t *testing.T) {
	prTarget := "on: pull_request_target\n"
	for _, tc := range []struct {
		name, source string
		want         []string
	}{
		// Trigger privilege.
		{"pull_request runs forks without secrets", workflowYAML("on: pull_request\n", "", headCheckoutStep, runStep, appKeyStep), nil},
		{"pull_request_target is privileged", workflowYAML(prTarget, "", headCheckoutStep, runStep, appKeyStep), []string{keyCheck}},
		{"repository_dispatch needs write access", workflowYAML("on: repository_dispatch\n", "", headCheckoutStep, "      - run: echo \"${{ github.event.client_payload.command }}\"\n", appKeyStep), nil},
		{"pull_request beside pull_request_target", workflowYAML("on: [pull_request, pull_request_target]\n", "", headCheckoutStep, runStep, appKeyStep), []string{keyCheck}},
		{"discussion_comment is public input", workflowYAML("on: discussion_comment\n", "", "      - run: echo \"${{ github.event.comment.body }}\"\n", appKeyStep), []string{keyCheck}},

		// Same-repository guard. What decides is the step that runs the untrusted
		// code: a guard that covers only the credential step leaves that code
		// running in the job.
		{"guarded job", workflowYAML(prTarget, "    if: "+sameRepositoryIf+"\n", headCheckoutStep, runStep, appKeyStep), nil},
		{"guarded untrusted step", workflowYAML(prTarget, "", headCheckoutStep, "      - run: ./test.sh\n        if: "+sameRepositoryIf+"\n", appKeyStep), nil},
		{"guarded checkout step", workflowYAML(prTarget, "", "      - uses: actions/checkout@v6\n        if: "+sameRepositoryIf+"\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n", runStep, appKeyStep), nil},
		{"guard only on the credential step", workflowYAML(prTarget, "", headCheckoutStep, runStep, "      - uses: actions/create-github-app-token@v3\n        if: "+sameRepositoryIf+"\n        with:\n          app-id: 123\n          private-key: ${{ secrets.APP_KEY }}\n"), []string{keyCheck}},
		{"guard inside an alternative", workflowYAML(prTarget, "    if: "+sameRepositoryIf+" || github.actor == 'dependabot[bot]'\n", headCheckoutStep, runStep, appKeyStep), []string{keyCheck}},
		{"actor check", workflowYAML(prTarget, "    if: github.actor == 'octocat'\n", headCheckoutStep, runStep, appKeyStep), []string{keyCheck}},
		{"fork flag is null outside a pull request", workflowYAML("on: issue_comment\n", "    if: github.event.pull_request.head.repo.fork == false\n", "      - run: echo \"${{ github.event.comment.body }}\"\n", appKeyStep), []string{keyCheck}},
		{"fork flag on pull_request_target", workflowYAML(prTarget, "    if: github.event.pull_request.head.repo.fork == false\n", headCheckoutStep, runStep, appKeyStep), nil},

		// OIDC needs id-token: write in the job's effective permissions.
		{"id-token at job level", workflowYAML(prTarget, jobIDTokenWrite, headCheckoutStep, runStep, awsRoleStep), []string{awsCheck}},
		{"id-token at workflow level", workflowYAML(prTarget+idTokenWrite, "", headCheckoutStep, runStep, awsRoleStep), []string{awsCheck}},
		{"job permissions override the workflow grant", workflowYAML(prTarget+idTokenWrite, "    permissions: {}\n", headCheckoutStep, runStep, awsRoleStep), nil},
		{"no permissions block", workflowYAML(prTarget, "", headCheckoutStep, runStep, awsRoleStep), nil},
		{"write-all", workflowYAML(prTarget+"permissions: write-all\n", "", headCheckoutStep, runStep, awsRoleStep), []string{awsCheck}},
		{"read-all", workflowYAML(prTarget+"permissions: read-all\n", "", headCheckoutStep, runStep, awsRoleStep), nil},
		{"block without id-token", workflowYAML(prTarget, "    permissions:\n      contents: read\n", headCheckoutStep, runStep, awsRoleStep), nil},
		{"static keys do not need id-token", workflowYAML(prTarget, "", headCheckoutStep, runStep, awsRoleStep+awsStaticKeys), []string{awsCheck}},

		// Untrusted checkout.
		{"base checkout after head checkout", workflowYAML(prTarget, "", headCheckoutStep, baseCheckoutStep, runStep, appKeyStep), []string{keyCheck}},
		{"merge ref", workflowYAML(prTarget, "", baseCheckoutStep+"        with:\n          ref: refs/pull/${{ github.event.number }}/merge\n", runStep, appKeyStep), []string{keyCheck}},
		{"head repository", workflowYAML(prTarget, "", baseCheckoutStep+"        with:\n          repository: ${{ github.event.pull_request.head.repo.full_name }}\n", runStep, appKeyStep), []string{keyCheck}},
		{"gh pr checkout", workflowYAML(prTarget, "", baseCheckoutStep, "      - run: gh pr checkout ${{ github.event.number }}\n", runStep, appKeyStep), []string{keyCheck}},
		{"git fetch of the pull ref", workflowYAML(prTarget, "", baseCheckoutStep, "      - run: git fetch origin pull/1/head && git checkout FETCH_HEAD\n", runStep, appKeyStep), []string{keyCheck}},
		{"default checkout is the base", workflowYAML(prTarget, "", baseCheckoutStep, runStep, appKeyStep), nil},

		// Script injection.
		{"head ref in run", workflowYAML(prTarget, "", "      - run: echo \"${{ github.event.pull_request.head.ref }}\"\n", appKeyStep), []string{keyCheck}},
		{"env indirection", workflowYAML(prTarget, "", "      - run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.pull_request.title }}\n", appKeyStep), nil},
		{"github-script", workflowYAML(prTarget, "", "      - uses: actions/github-script@v7\n        with:\n          script: console.log(\"${{ github.event.pull_request.title }}\")\n", appKeyStep), []string{keyCheck}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, f := range parsedWorkflowFindings(t, tc.source) {
				got = append(got, f.CheckID)
			}
			sort.Strings(got)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestWorkflowPathFindingSaysWhyItFired(t *testing.T) {
	findings := parsedWorkflowFindings(t, workflowYAML("on: [pull_request, pull_request_target]\n", jobIDTokenWrite, headCheckoutStep, baseCheckoutStep, runStep, appKeyStep, awsRoleStep))
	require.Len(t, findings, 2)
	for _, f := range findings {
		require.Equal(t, `["pull_request_target"]`, f.Metadata["public_input_triggers"])
		require.Equal(t, "build", f.Metadata["job"])
		require.Equal(t, "2", f.Metadata["untrusted_step"])
		require.Equal(t, "run_after_checkout", f.Metadata["untrusted_reason"])
		require.Equal(t, "step 0 actions/checkout ref: github.event.pull_request.head.", f.Metadata["untrusted_evidence"])
		require.Equal(t, "complete", f.Metadata["workflow_coverage"])
		require.Equal(t, "potential_path", f.Metadata["evidence"])
		require.Equal(t, "unverified", f.Metadata["execution"])
		require.Equal(t, "unconditional", f.Metadata["condition"])
		require.Contains(t, f.Description, "unverified")
	}
	require.Equal(t, keyCheck, findings[0].CheckID)
	require.Equal(t, "github_app_private_key", findings[0].Metadata["credential"])
	require.Equal(t, "3", findings[0].Metadata["credential_step"])
	require.Equal(t, `["APP_KEY"]`, findings[0].Metadata["credential_references"])
	require.Equal(t, awsCheck, findings[1].CheckID)
	require.Equal(t, "cloud_identity_oidc", findings[1].Metadata["credential"])
	require.Equal(t, "requested", findings[1].Metadata["oidc"])
	require.Equal(t, "arn:aws:iam::123456789012:role/deploy", findings[1].Metadata["target"])
}

// The cloud declaration is recorded whether or not the finding fires.
func TestWorkflowOIDCGateKeepsTheDeclaration(t *testing.T) {
	c := New()
	c.workflowTree = func(context.Context, string, string, repo) ([]string, bool) {
		return []string{".github/workflows/ci.yml"}, true
	}
	c.workflowFile = func(context.Context, string, string, repo, string) (string, bool) {
		return workflowYAML("on: pull_request_target\n", "", headCheckoutStep, runStep, awsRoleStep), true
	}
	inventory := c.collectWorkflowVisibility(t.Context(), "", "", []repo{{FullName: "org/public", Visibility: "public", DefaultBranch: "main"}}, nil, appInventory{})
	require.Empty(t, inventory.Findings)
	require.Len(t, inventory.Assets, 2)
	require.Equal(t, "declared_ci_access", inventory.Assets[1].Type)
	require.Contains(t, inventory.Assets[0].Metadata["cloud_declarations"], `"oidc":"not_granted"`)
	require.Equal(t, `["pull_request_target"]`, inventory.Assets[0].Metadata["public_input_triggers"])
}
