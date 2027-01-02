package iac

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWorkflowActionAndLintPrecision(t *testing.T) {
	for _, tc := range []struct{ action, inputs, scope string }{
		{"actions/create-github-app-token", "private-key: '${{ secrets.KEY }}'\n          app-id: 123", "current"},
		{"tibdex/github-app-token", "private_key: '${{ secrets.KEY }}'\n          app_id: 123", "installation"},
		{"peter-murray/workflow-application-token-action", "application_private_key: '${{ secrets.KEY }}'\n          application_id: 123", "installation"},
		{"getsentry/action-github-app-token", "private_key: '${{ secrets.KEY }}'\n          app_id: 123", "installation"},
	} {
		src := fmt.Sprintf("on: issue_comment\njobs:\n  a:\n    steps:\n      - uses: %s@v1\n        with:\n          %s\n", tc.action, tc.inputs)
		w, err := ParseWorkflowSupplyChain("test.yml", []byte(src), "example/repo")
		require.NoError(t, err)
		require.Len(t, w.Tokens, 1)
		require.True(t, w.Tokens[0].CredentialProvided)
		require.Equal(t, "123", w.Tokens[0].AppID)
		require.Equal(t, tc.scope, w.Tokens[0].Scope)
	}
	require.False(t, unpinnedThirdParty("example/action@v1", "example"))
	require.True(t, unpinnedThirdParty("docker://example/image:latest", "example"))
	require.False(t, unpinnedThirdParty("docker://example/image@sha256:"+"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "example"))
	src := `on: pull_request_target
jobs:
  inline:
    permissions: {contents: read}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: '${{ github.event.pull_request.head.sha }}'
      - uses: docker/build-push-action@v6
      - uses: actions/create-github-app-token@v1
        with: {private-key: '${{ secrets.KEY }}'}
  caller:
    uses: example/reusable/.github/workflows/test.yml@v1
`
	w, err := ParseWorkflowSupplyChain("test.yml", []byte(src), "example/repo")
	require.NoError(t, err)
	require.Equal(t, LintPermissionsDeclared, w.Lint.Permissions)
	require.True(t, w.Tokens[0].UntrustedExecution)
}

func TestActionsThatExecuteCheckedOutCode(t *testing.T) {
	checkout := supplyStep{Uses: "actions/checkout@v4", With: map[string]any{"ref": "${{ github.event.pull_request.head.sha }}"}}
	for _, action := range []string{"docker/build-push-action", "golangci/golangci-lint-action", "reviewdog/action-test", "super-linter/super-linter", "github/codeql-action/autobuild"} {
		hit := untrustedJob(supplyJob{Steps: []supplyStep{checkout, {Uses: action + "@v1"}}}, true)
		require.NotNil(t, hit, action)
	}
	hit := untrustedJob(supplyJob{Steps: []supplyStep{checkout, {Uses: "actions/setup-node@v4", With: map[string]any{"cache": "npm"}}}}, true)
	require.NotNil(t, hit)
	require.Nil(t, untrustedJob(supplyJob{Steps: []supplyStep{checkout, {Uses: "actions/setup-node@v4"}}}, true))
	for _, action := range []string{"hashicorp/setup-terraform", "reviewdog/action-setup"} {
		require.Nil(t, untrustedJob(supplyJob{Steps: []supplyStep{checkout, {Uses: action + "@v1"}}}, true))
	}
}

func TestCloudCredentialObservationDoesNotChangeDeclarations(t *testing.T) {
	w := WorkflowSupplyChain{Cloud: []WorkflowCloud{{Job: "job", Step: 3, Provider: "aws", CredentialProvided: true}}}
	require.False(t, w.Declarations().Cloud[0].CredentialProvided)
	require.Zero(t, w.Declarations().Cloud[0].Step)
	require.True(t, w.Cloud[0].CredentialProvided)
}

func TestThirdPartyTokenInputs(t *testing.T) {
	src := `on: issue_comment
jobs:
  job:
    steps:
      - uses: tibdex/github-app-token@v2
        with:
          app_id: 123
          private_key: '${{ secrets.KEY }}'
          repositories: '["example/one", "example/two"]'
          permissions: '{"contents":"write","issues":"read"}'
      - uses: peter-murray/workflow-application-token-action@v1
        with:
          application_id: 123
          application_private_key: '${{ secrets.KEY }}'
          organization: other
          permissions: 'contents:write,issues:read'
      - uses: getsentry/action-github-app-token@v1
        with:
          app_id: 123
          private_key: '${{ secrets.KEY }}'
          scope: other
`
	w, err := ParseWorkflowSupplyChain("test.yml", []byte(src), "example/repo")
	require.NoError(t, err)
	require.Equal(t, []string{"one", "two"}, w.Tokens[0].Repositories)
	require.Equal(t, "selected", w.Tokens[0].Scope)
	for _, tok := range w.Tokens[:2] {
		require.Equal(t, "selected", tok.PermissionScope)
		require.Equal(t, map[string]string{"contents": "write", "issues": "read"}, tok.Permissions)
	}
	require.Equal(t, "other", w.Tokens[1].Owner)
	require.Equal(t, "other", w.Tokens[2].Owner)
	src = strings.Replace(src, "[\"example/one\", \"example/two\"]", "example/one,example/two", 1)
	w, err = ParseWorkflowSupplyChain("test.yml", []byte(src), "example/repo")
	require.NoError(t, err)
	require.Equal(t, []string{"one", "two"}, w.Tokens[0].Repositories)
}

func TestCallerInheritsWriteAllAndDigestValidation(t *testing.T) {
	src := "on: push\npermissions: write-all\njobs:\n  caller:\n    uses: example/repo/.github/workflows/a.yml@v1\n"
	w, err := ParseWorkflowSupplyChain("test.yml", []byte(src), "example/repo")
	require.NoError(t, err)
	require.Equal(t, LintPermissionsWriteAll, w.Lint.Permissions)
	require.True(t, unpinnedThirdParty("docker://example/image@sha256:"+strings.Repeat("z", 64)))
	require.True(t, unpinnedThirdParty("/action@v1", ""))
}
