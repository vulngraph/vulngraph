package graphstore

// GitHub investigations retain declaration/grant edges and their evidence.
// They do not turn observed membership into confirmed credential use.
var githubInvestigationQueries = []NamedQuery{
	{
		Name:        "github_app_repositories",
		Description: "Observed GitHub App installations and repository memberships. Inspect edge coverage; membership does not prove write access or successful token use.",
		Params:      []string{},
		Query: `MATCH (app:Asset)-[a:GitHubAppInstallation]->(installation:Asset)
MATCH (installation)-[i:GitHubInstallationGrant]->(grant:Asset)
MATCH (grant)-[g:GitHubGrantRepository]->(repo:Repo)
RETURN app, a, installation, i, grant, g, repo
LIMIT 50`,
	},
	{
		Name:        "github_token_cross_repository",
		Description: "Installation-wide token declarations linked to another observed repository. Potential scope only: source visibility, permissions and execution require review.",
		Params:      []string{},
		Query: `MATCH (source:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[t:GitHubWorkflowToken]->(token:Asset)
MATCH (token)-[a:GitHubTokenGrant]->(grant:Asset)
MATCH (grant)-[g:GitHubGrantRepository]->(target:Repo)
WHERE source.id <> target.id
RETURN source, w, workflow, t, token, a, grant, g, target
LIMIT 50`,
	},
	{
		Name:        "github_token_selected_repositories",
		Description: "Current-repository or selected-repository token targets. Narrowing a token does not narrow the App private key supplied to its job.",
		Params:      []string{},
		Query: `MATCH (repo:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[t:GitHubWorkflowToken]->(token:Asset)
MATCH (token)-[r:GitHubTokenRepository]->(target:Repo)
RETURN repo, w, workflow, t, token, r, target
LIMIT 50`,
	},
	{
		Name:        "github_workflow_cloud_escalation",
		Description: "Declared workflow identity joined to an observed cloud role and an escalation or assumption edge. Runtime federation and execution are unverified.",
		Params:      []string{},
		Query: `MATCH (repo:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[f:FederatedAccessAsset]->(role:IamRole)
MATCH (role)-[e:CanEscalateTo|CanAssume]->(target:IamRole)
WHERE workflow.type = 'github_workflow'
RETURN repo, w, workflow, f, role, e, target
ORDER BY target.score DESC
LIMIT 25`,
	},
	{
		Name:        "github_workflow_cloud_secrets",
		Description: "Declared workflow identity joined to a cloud role with modeled secret access. Review trust, runtime conditions and edge evidence before treating it as usable access.",
		Params:      []string{},
		Query: `MATCH (repo:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[f:FederatedAccessAsset]->(role:IamRole)
MATCH (role)-[s:AccessesSecret]->(secret:Asset)
WHERE workflow.type = 'github_workflow'
RETURN repo, w, workflow, f, role, s, secret
LIMIT 25`,
	},
	{
		Name:        "github_token_deployed_service",
		Description: "Potential cross-repository App-token scope joined to a deployed service and its runtime identity. Repository membership alone does not prove code write or deployment permission.",
		Params:      []string{},
		Query: `MATCH (source:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[t:GitHubWorkflowToken]->(token:Asset)
MATCH (token)-[a:GitHubTokenGrant]->(grant:Asset)
MATCH (grant)-[g:GitHubGrantRepository]->(target:Repo)
MATCH (target)-[d:DeploysToService]->(service:Asset)
MATCH (service)-[r:ExecutesAs|HasRole]->(role:IamRole)
WHERE source.id <> target.id
RETURN source, w, workflow, t, token, a, grant, g, target, d, service, r, role
LIMIT 25`,
	},
	{
		Name:        "github_reusable_workflows",
		Description: "Workflow call declarations, including unresolved external references. A reference does not prove that the callee ran or that inherited secrets were used.",
		Params:      []string{},
		Query: `MATCH (repo:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[c:GitHubWorkflowCall]->(reference:Asset)
RETURN repo, w, workflow, c, reference
LIMIT 50`,
	},
}
