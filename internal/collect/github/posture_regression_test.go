package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect/iac"
)

func TestVerifiedPermissionKeepsUniformAbsentClassicRules(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		data := map[string]any{}
		for _, match := range bpQueryRe.FindAllStringSubmatch(request.Query, -1) {
			ref := map[string]any{"branchProtectionRule": nil}
			if strings.Contains(request.Query, "rules(first:") {
				ref["rules"] = map[string]any{"pageInfo": map[string]any{"hasNextPage": false}, "nodes": []any{map[string]any{
					"type": "PULL_REQUEST", "repositoryRuleset": map[string]any{"enforcement": "ACTIVE", "bypassActors": map[string]any{"totalCount": 0}},
					"parameters": map[string]any{"requiredApprovingReviewCount": 1},
				}}}
			}
			data[match[1]] = map[string]any{"defaultBranchRef": ref}
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"data": data}))
	}))
	defer srv.Close()
	names := make([]string, 75)
	for i := range names {
		names[i] = fmt.Sprintf("example/repo%d", i)
	}
	c := newTestCollector(srv)
	repos := bpRepos(names...)
	got := c.collectBranchProtection(context.Background(), srv.URL, "token", repos, true)
	require.Len(t, got, len(names))
	reviews, rules := c.collectReviewRequirements(context.Background(), srv.URL, "token", repos, got)
	require.Len(t, rules, len(names))
	for _, name := range names {
		require.Equal(t, branchProtectionDisabled, got[name])
		require.Equal(t, "true", branchPosture(reviews[name], rules[name], true)[metaReviewStaleKept])
	}
}

func TestStaleReviewAndClassicBypassEvidence(t *testing.T) {
	r := withRuleset(pullRequestRule(1, false), "ACTIVE", &totalCount{TotalCount: 2})
	require.Equal(t, "true", posture(nil, []reviewRule{r}, false)[metaReviewStaleKept])
	r.RepositoryRuleset.Enforcement = "EVALUATE"
	require.Equal(t, "false", posture(nil, []reviewRule{r}, false)[metaReviewStaleKept])
	classic := classicReview(true, true)
	classic.BypassPullRequestAllowances.TotalCount = 3
	rules, ok := observeBranchRules(classic, nil, false)
	require.True(t, ok)
	require.Equal(t, "3", rules.Metadata()["classic_review_bypass_actors"])
	require.Equal(t, "3", combineReview(classic, nil, false).Metadata()["review_bypass_actors"])
}

func TestWorkflowKeylessAndForkPosture(t *testing.T) {
	var r repo
	require.NoError(t, json.Unmarshal([]byte(`{"full_name":"example/public","visibility":"public","fork":true,"is_template":true}`), &r))
	require.True(t, r.Fork)
	require.True(t, r.IsTemplate)
	repos := []repo{r, {FullName: "example/private", Visibility: "private"}}
	install := observedInstallation(1, 123, "example", "example/public", "example/private")
	tok := iac.WorkflowToken{AppID: "123", Owner: "example", Job: "job", Scope: "installation", PermissionScope: "installation", PublicInput: true, UntrustedExecution: true}
	w := iac.WorkflowSupplyChain{Path: ".github/workflows/test.yml", Tokens: []iac.WorkflowToken{tok}}
	idx := newAppScopeIndex(appSnapshot{Installations: []appInstallation{install}}, repos)
	assets, _, findings := projectWorkflowVisibility("base", r, workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{w}}, idx)
	require.Equal(t, "true", assets[0].Metadata["source_is_fork"])
	require.Empty(t, findings)
	tok.CredentialProvided = true
	w.Tokens = []iac.WorkflowToken{tok}
	_, _, findings = projectWorkflowVisibility("base", r, workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{w}}, idx)
	require.NotEmpty(t, findings)
	install.Membership = "unknown"
	install.Selection = "selected"
	idx = newAppScopeIndex(appSnapshot{Installations: []appInstallation{install}}, repos)
	for _, scope := range []string{"current", "installation"} {
		tok.Scope = scope
		_, _, resolution, permissions := resolveTokenScope("base", r, tok, "id", idx, "complete")
		require.Equal(t, "unknown", resolution)
		require.Equal(t, "write", permissions["contents"])
	}
}

func TestOnlyRepositoryPermissionsCountForAllRepos(t *testing.T) {
	i := appInstallation{Coverage: "observed", Selection: "all", Permissions: map[string]string{"members": "write", "organization_secrets": "write"}}
	require.Equal(t, "false", thirdPartyPosture(i, "third_party")[metaThirdPartyAllReposWrite])
	i.Permissions["contents"] = "write"
	require.Equal(t, "true", thirdPartyPosture(i, "third_party")[metaThirdPartyAllReposWrite])
	for _, permission := range []string{"discussions", "artifact_metadata"} {
		i.Permissions = map[string]string{permission: "write"}
		require.Equal(t, "true", thirdPartyPosture(i, "third_party")[metaThirdPartyAllReposWrite])
	}
}

func TestCloudJobsProduceSeparateFindings(t *testing.T) {
	src := `on: issue_comment
permissions: {id-token: write}
jobs:
  a:
    steps:
      - run: echo '${{ github.event.comment.body }}'
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: '${{ secrets.KEY }}'
  b:
    steps:
      - run: echo '${{ github.event.comment.body }}'
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: '${{ vars.ROLE }}'
`
	w, err := iac.ParseWorkflowSupplyChain(".github/workflows/test.yml", []byte(src), "example/repo")
	require.NoError(t, err)
	_, _, findings := projectWorkflowVisibility("base", repo{FullName: "example/repo", Visibility: "public"}, workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{w}}, appScopeIndex{})
	require.Len(t, findings, 2)
	require.NotEqual(t, findings[0].ID, findings[1].ID)
}

func TestMissingOrgPermissionSkipsOrgInstallations(t *testing.T) {
	var orgRequests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			_, _ = w.Write([]byte(`{"id":123}`))
		case "/app/installations":
			_, _ = w.Write([]byte(`[{"id":1,"app_id":123,"account":{"type":"Organization","login":"example"},"repository_selection":"all","permissions":{"contents":"read"},"suspended_at":null}]`))
		case "/orgs/example/installations":
			orgRequests++
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := New()
	c.client = srv.Client()
	got := c.collectAppInventory(t.Context(), srv.URL, "jwt", "token", "1", nil, false, nil, map[string]string{})
	require.Zero(t, orgRequests)
	require.Equal(t, "unknown", got.Snapshot.Coverage)
	require.Equal(t, []string{permOrgAdministration}, got.Snapshot.MissingPermissions)
}

func TestCloudFindingClosesLegacyWorkflowID(t *testing.T) {
	cloud := iac.WorkflowCloud{Job: "job", Provider: "aws", Target: "arn:aws:iam::000000000000:role/example", Resolved: true, PublicInput: true, UntrustedExecution: true}
	w := iac.WorkflowSupplyChain{Path: "test.yml", Cloud: []iac.WorkflowCloud{cloud}}
	r := repo{FullName: "example/repo", Visibility: "public"}
	snapshot := workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{w}}
	prior := map[string]map[string]string{r.FullName: {"workflow_snapshot": jsonString(snapshot)}}
	snapshot.Workflows[0].Cloud[0].CredentialProvided = true
	current := repoWorkflowInventory("base", r, snapshot, appScopeIndex{})
	closures := workflowClosures("base", []repo{r}, prior, current, appInventory{})
	require.NotEmpty(t, closures)
	require.Equal(t, "github-workflow-public-input-cloud-aws:"+workflowID("base", r.FullName, w), closures[0].ID)
}

func TestUnresolvedCloudCredentialPaths(t *testing.T) {
	for _, tc := range []struct{ provider, action, key string }{
		{"gcp", "google-github-actions/auth", "credentials_json"},
		{"azure", "azure/login", "creds"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			source := fmt.Sprintf("on: issue_comment\njobs:\n  job:\n    steps:\n      - run: echo '${{ github.event.comment.body }}'\n      - uses: %s@v1\n        with:\n          %s: '${{ secrets.CREDENTIAL }}'\n", tc.action, tc.key)
			w, err := iac.ParseWorkflowSupplyChain("test.yml", []byte(source), "example/repo")
			require.NoError(t, err)
			_, _, findings := projectWorkflowVisibility("base", repo{FullName: "example/repo", Visibility: "public"}, workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{w}}, appScopeIndex{})
			require.Len(t, findings, 1)
			require.Equal(t, "github-workflow-public-input-cloud-"+tc.provider, findings[0].CheckID)
		})
	}
}

func TestFederatedCloudRequiresOIDCRegardlessOfTarget(t *testing.T) {
	for _, unresolved := range []bool{true, false} {
		d := iac.WorkflowCloud{PublicInput: true, UntrustedExecution: true, Federated: true, UnresolvedTarget: unresolved, OIDC: "not_granted"}
		require.False(t, cloudPathPotential(d))
		d.OIDC = "requested"
		require.True(t, cloudPathPotential(d))
		d.Federated, d.OIDC = false, "not_granted"
		require.True(t, cloudPathPotential(d))
	}
}

func TestMultipleCloudStepsAndLegacyClosure(t *testing.T) {
	r := repo{FullName: "example/repo", Visibility: "public"}
	cloud := iac.WorkflowCloud{Job: "job", Step: 1, Provider: "aws", CredentialProvided: true, PublicInput: true, UntrustedExecution: true}
	w := iac.WorkflowSupplyChain{Path: "test.yml", Cloud: []iac.WorkflowCloud{cloud, cloud}}
	w.Cloud[1].Step = 2
	snapshot := workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{w}}
	current := repoWorkflowInventory("base", r, snapshot, appScopeIndex{})
	require.Len(t, current.Findings, 2)
	require.NotEqual(t, current.Findings[0].ID, current.Findings[1].ID)
	partial := snapshot
	partial.Coverage = "unknown"
	prior := map[string]map[string]string{r.FullName: {"workflow_snapshot": jsonString(partial)}}
	closures := workflowClosures("base", []repo{r}, prior, current, appInventory{})
	ids := []string{}
	for _, c := range closures {
		ids = append(ids, c.ID)
	}
	wid := workflowID("base", r.FullName, w)
	require.Contains(t, ids, "github-workflow-public-input-cloud-aws:"+wid)
	require.Contains(t, ids, "github-workflow-public-input-cloud-aws:"+wid+":job:job")
}

func TestUnknownCurrentMembershipHasNoEffectivePermissions(t *testing.T) {
	r := repo{FullName: "example/repo", Visibility: "public"}
	i := observedInstallation(1, 123, "example", "example/other")
	i.Membership = "unknown"
	idx := newAppScopeIndex(appSnapshot{Installations: []appInstallation{i}}, []repo{r})
	tok := iac.WorkflowToken{AppID: "123", Owner: "example", Scope: "current", PermissionScope: "installation", CredentialProvided: true}
	_, _, resolution, permissions := resolveTokenScope("base", r, tok, "id", idx, "complete")
	require.Equal(t, "unknown", resolution)
	require.Nil(t, permissions)
	tok.CredentialProvided = false
	w := iac.WorkflowSupplyChain{Path: "test.yml", Tokens: []iac.WorkflowToken{tok}}
	assets, _, _ := projectWorkflowVisibility("base", r, workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{w}}, idx)
	require.NotContains(t, assets[1].Metadata, "effective_permissions")
}

func TestUnresolvedCloudOIDCWithoutPermissionDoesNotReport(t *testing.T) {
	step := "      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n          role-to-assume: '${{ vars.ROLE }}'\n"
	top := "on: pull_request_target\n"
	require.Empty(t, parsedWorkflowFindings(t, workflowYAML(top, "", headCheckoutStep, runStep, step)))
	require.Len(t, parsedWorkflowFindings(t, workflowYAML(top+idTokenWrite, "", headCheckoutStep, runStep, step)), 1)
}

func TestUnknownCloudTargetDoesNotClosePriorFinding(t *testing.T) {
	r := repo{FullName: "example/repo", Visibility: "public"}
	cloud := iac.WorkflowCloud{Job: "job", Provider: "aws", CredentialProvided: true, PublicInput: true, UntrustedExecution: true}
	old := workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{{Path: "test.yml", Cloud: []iac.WorkflowCloud{cloud}}}}
	prior := map[string]map[string]string{r.FullName: {"workflow_snapshot": jsonString(old)}}
	cloud.CredentialProvided = false
	now := workflowSnapshot{Coverage: "complete", Workflows: []iac.WorkflowSupplyChain{{Path: "test.yml", Cloud: []iac.WorkflowCloud{cloud}}}}
	current := repoWorkflowInventory("base", r, now, appScopeIndex{})
	require.Empty(t, current.Findings)
	require.Empty(t, workflowClosures("base", []repo{r}, prior, current, appInventory{}))
}
