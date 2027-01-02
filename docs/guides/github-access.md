# Which GitHub workflow can reach a deployment repository?

In the demo, a review workflow in the public `acme-corp/community-tools` repository requests an App token. Its installation includes the private `acme-corp/ai-gateway` repository. Work through the token declaration, the installation grant and the deployment relationship before deciding what to change.

## Follow the token

1. [Sync the demo connector](../getting-started.md#2-explore-the-demo). In **Graph → Browse all queries**, choose **GitHub Apps & workflows**. Run the workflow-token-to-deployed-service investigation, or paste its Cypher below.
2. Read the path from left to right. Identify the source workflow, the App installation grant, the other repository, the service it deploys and the service’s runtime identity.

```cypher
MATCH (source:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[t:GitHubWorkflowToken]->(token:Asset)
MATCH (token)-[a:GitHubTokenGrant]->(grant:Asset)
MATCH (grant)-[g:GitHubGrantRepository]->(target:Repo)
MATCH (target)-[d:DeploysToService]->(service:Asset)
MATCH (service)-[r:ExecutesAs|HasRole]->(role:IamRole)
WHERE source.id <> target.id
RETURN source, w, workflow, t, token, a, grant, g, target, d, service, r, role
LIMIT 25
```

Open **Token scope evidence and unresolved targets**. Compare the installation-wide declaration with the current-repository token. Look at scope, permissions and conditions. A workflow declaration alone cannot tell you that a token was minted or used. [Token evidence query](../queries.md#token-scope-evidence-and-unresolved-targets)

In **Findings → Supply chain**, search for `Demo:`. Read the private-key finding alongside the token scope. Narrowing a token can limit that token while the App key used to mint it still warrants a separate review. The demo findings are labeled, synthetic examples. [Explore the demo](../getting-started.md#2-explore-the-demo)

## Review a real installation

Connect GitHub with read access to the repositories you intend to cover. Repository **Contents: read** supports workflow inspection. Organization **Administration: read** is the separate, optional grant for enumerating organization installations. Repository **Pull requests: read** lets Vulngraph follow the pull requests an agent opens for a code fix; without it `link_pull_request` refuses and the rest of the connector works. Confirm which repositories the installation can see before interpreting an empty result. [GitHub permission matrix](../iam/identity-and-code-connectors.md#github-app)

In **Inventory**, select `github_app_installation`. Inspect the returned metadata for `app_relationship`, `permissions` and `permissions_current`. Prioritize third-party installations with write or admin permission on deployment repositories. An unknown owner or permission state needs verification in GitHub.

For a finding, review the workflow file. Check which event can start the job, whether it executes outsider-controlled input, which App credential it references, and the installation’s effective repository access. Use that evidence to decide whether to narrow an installation, isolate the credential in a trusted job, or remove unused access. Verify changes in GitHub, sync again, and inspect the resulting path. [Checks and evidence requirements](../queries.md#github-apps-and-workflows)

The workflow parser recognises `actions/create-github-app-token` and the third-party actions `tibdex/github-app-token`, `peter-murray/workflow-application-token-action`, and `getsentry/action-github-app-token`. Their declarations describe potential access, not observed token use. Workflow and App-token-scope ownership can resolve from the parent repository's path-matched `CODEOWNERS`.

## Check GitHub OIDC trust in AWS

The AWS connector evaluates GitHub Actions OIDC trust on IAM roles. The checks report:

| Check ID | Condition |
|---|---|
| `aws-iam-github-oidc-unscoped-subject` | Subject is not scoped |
| `aws-iam-github-oidc-wildcard-repo` | Subject permits a repository wildcard |
| `aws-iam-github-oidc-wildcard-ref` | Subject permits any repository ref |
| `aws-iam-github-oidc-missing-aud` | Audience is not pinned |

Workflow scoring considers graph edges to privileged cloud identities or write-capable App tokens. A public non-fork workflow with an exploitable flaw and a privileged credential path can be `must_fix`; private workflow paths with privileged targets are elevated rather than paged. The collector records repository `is_fork` and workflow `source_is_fork`; a fork without a privileged target is not promoted by this workflow rule, but a trust-policy-backed privileged path can still matter. Missing peer or repository evidence remains unmeasured. Review the trust policy and graph evidence; a declared path is not proof of execution.
