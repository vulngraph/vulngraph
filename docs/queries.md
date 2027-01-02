# Query cookbook

The Graph page offers Cypher investigations and point-and-click presets. Six run with one click from
the **Quick starts** row (CanAssume chains, high-risk exposed assets, internet to escalation target,
security groups open to 0.0.0.0/0, and, with a Kubernetes connector, exposed Kubernetes workloads and the
full supply chain attack path);
the rest are under **Browse all 79 queries**. The library search matches all keywords across query names,
descriptions, categories, IDs and Cypher. Global **⌘K** / **Ctrl+K** search also finds queries.
Or paste a Cypher example into an MCP client's `run_cypher` tool.
They are read-only and run against the graph Vulngraph builds from your connectors. The queryable
node labels are `Asset`, `IamRole`, `Repo`, `K8sWorkload`, `` `Group` ``, `PermissionSet`, `DataClass`
and `CloudAccount`; [`architecture.md`](architecture.md) describes the graph.
Score thresholds are the current bands (page 81, high 61, pipeline 50).

The UI catalogue is `internal/graphschema/examples.json`, the same list agents are offered. Every
entry is checked against the graph schema in CI. The examples below cover
common investigations. The GitHub examples, and the 24 questions on public-trust roles, the second ring,
store exposure, cluster-admin pods, SSO admins, KEV images and undeclared assets, also run against the
native graph in tests, each with rows it must return and near misses it must not.

Package inventory is queried on demand. Use the structured graph query/expand
API with `depends_on` and `runs_package`. Internal graph API clients can use the
named queries `package_source_repos` and `package_running_workloads` with a `name`
parameter.
These memberships and Package nodes are not available to raw Cypher. Package
findings remain available in inventory; runtime reachability is evaluated through
the workloads that use them. The resident risk score includes the highest package
inventory risk score as a floor before graph propagation.

Package named queries start with at most 100 seeds and return at most 2,000 nodes
and 5,000 edges. A `truncated` response is a partial view; use a specific package
name or ID to narrow the investigation.

## GitHub Apps and workflows

These investigations follow existing App, installation, token and workflow
relationships. They do not identify vulnerable Action versions or prove that
credentials were used. The graph-shaped result currently exposes topology;
use **Token scope evidence and unresolved targets** for coverage, conditions,
permissions and execution evidence. Inspect the asset's inventory metadata for
repository visibility, workflow path and secret-reference names. The resident
`Repo` label does not carry a public/private field.

App and installation assets are available in Inventory and Graph. The Identity
page's current census excludes `github_app` and `github_app_installation`;
its totals are not an inventory of every GitHub principal.

Organization and fine-grained token assets (`github_org`, `github_pat`) appear in
Inventory when the optional organization permissions are approved
([connector permissions](iam/identity-and-code-connectors.md#optional-organization-permissions-settings-secrets-and-fine-grained-tokens)).
A `github_pat` limited to chosen repositories has a `GitHubGrantRepository` edge to each
listed repository, and `repositories_coverage` says whether that list was read in full. A
setting the token could not read has no key on the `github_org` asset; its
`missing_permissions` and `unread` say why.

**Whose App, installed where.** The graph carries topology only, so ownership is
read from inventory metadata, not from Cypher. A `github_app` records `owner`,
`owner_type` (`user`, `organization`, `enterprise`) and its declared
`permissions` and `events`. Each `github_app_installation` and `github_app_grant`
records `target_type`, `account_type`, `events`, and two derived values:
`app_relationship` (`own`, `first_party`, `enterprise_owned`, `third_party` or
`unknown`) and `permissions_current` (`true`, `false` or `unknown`; `false` means
the grant differs from what the App now declares, as with a pending or declined
permission update). To list third-party Apps that can write, open Inventory,
choose type `github_app_installation`, and keep the rows whose
`app_relationship` is `third_party` and whose `permissions` contain a `write` or
`admin` level. Inventory has no metadata filter, so that selection is made on the
returned rows. `unknown` is not `third_party`: it means the owner was not read.

**Where the findings are.** In Findings, choose **Supply chain**. The GitHub
collector already emits these checks when the required evidence is available:

| Check ID | Evidence required |
|---|---|
| `github-app-key-untrusted-job` | Known repository visibility, a fully parsed workflow file, a privileged outsider-triggerable trigger, potential untrusted execution and an App private-key input in the job |
| `github-app-public-input-private-access` | Known visibility, a fully parsed workflow file, a privileged outsider-triggerable trigger, potential untrusted execution, another observed private repository in the token scope and effective repository-content permission |
| `github-workflow-public-input-cloud-aws` (also `-gcp`, `-azure`) | Known visibility, a fully parsed workflow file, a privileged outsider-triggerable trigger, potential untrusted execution, a resolved literal cloud target and, for an OIDC login, `id-token: write` in the job's effective permissions |

What each term means, from the workflow file alone:

- **Privileged outsider-triggerable trigger**: `pull_request_target`,
  `issue_comment`, `issues`, `discussion`, `discussion_comment` or
  `workflow_run`. `pull_request` and its review events do not count: from a
  fork they run with no secrets and a read-only token. `repository_dispatch`,
  `workflow_dispatch`, `push`, `schedule`, `merge_group` and `workflow_call`
  need write access to trigger.
- **Potential untrusted execution**: a `run:` step or a local `uses: ./` action
  after a step that checked out pull-request code (an `actions/checkout` `ref`
  or `repository` taken from the pull request or the triggering workflow run,
  `gh pr checkout`, `git fetch` of a `pull/` ref, `git checkout` of the head),
  or an attacker-controlled `${{ }}` context (titles, bodies, head ref and
  label, commit messages and authors, page names) written straight into `run:`
  or into the `script` of `actions/github-script`. A later checkout of a trusted
  ref does not undo an earlier one. The same context passed through `env:` is
  not reported.
- **Same-repository guard**: steps whose job or step `if:` requires
  `github.event.pull_request.head.repo.full_name == github.repository` as a
  conjunct never run for an outsider and are ignored.
  `github.event.pull_request.head.repo.fork == false` (or `!…fork`) counts only
  when `pull_request_target` is the workflow's only privileged trigger, because
  that test is true on events that carry no pull request. A guard inside `||`,
  an actor or author-association check, or an expression that cannot be split
  into `&&` terms is not a guard. A guard only on the step that declares the
  credential does not remove the finding: the untrusted step still runs in the
  job.
- **OIDC**: a login that assumes its identity through GitHub OIDC obtains a
  token only if the job's `permissions` (or, when the job has none, the
  workflow's) grant `id-token: write` or are `write-all`. Without that grant
  the declaration is still recorded, with `oidc: not_granted`, and no finding
  is raised. A login with static credentials is not gated on it.

Each finding's metadata names the triggers (`public_input_triggers`), the job,
the step that made it untrusted and why (`untrusted_step`, `untrusted_reason`,
`untrusted_evidence`) and the kind of credential (`credential`). No step
content or secret value is stored.

Disabled jobs do not produce these findings. Conditions, credentials, trust and
successful execution are not proven by static declarations. Missing permissions,
unresolved App IDs and unknown selected-repository memberships can prevent a
finding; their absence is not a clean security assessment. A workflow file that
could not be read or parsed produces no finding of its own and leaves the
repository's `workflow_coverage` at `unknown`, with `workflow_coverage_reason`
naming the file and why (or an archived or empty repository, or a workflow
directory that could not be listed), but it no longer hides the findings of the
files that were parsed; findings are resolved only by a complete read. A
workflow that was edited (its declarations, and so its id, changed) or deleted
is retired per repository, its findings closed, once that repository's workflow
directory was listed in full and every listed file was parsed or carried from
its stored snapshot, even on a sweep that left other repositories unread. The following are not evaluated, so a path through them is neither
reported nor ruled out: environment protection rules and required reviewers,
organisation and repository settings for approving fork pull-request workflows,
reusable workflows (the call site is recorded, the called file is not
followed), third-party actions that check out or run pull-request code, a
fetch and its execution inside one `run:` step, head refs passed through
`env:`, and workflow files on non-default branches.
The parser recognizes `actions/create-github-app-token`, not arbitrary scripts
that mint tokens. [Connector permissions](iam/identity-and-code-connectors.md#github-app)
and the [GitHub access guide](guides/github-access.md) explain coverage.

**Vulnerable Actions are a separate gap.** Vulngraph flags unpinned Actions (`github-workflow-unpinned-action`), but has no general third-party Action version/advisory matcher. Imported GitHub code-scanning alerts can include workflow issues if another tool reports them, and Vulngraph's own CI use of zizmor does not scan customer workflows. A mutable tag, unsafe trigger, and advisory-confirmed vulnerable Action are different findings; these examples do not relabel one as another.

`LIMIT` bounds returned paths, not the amount of graph traversal. Add a specific
repository ID to the first `MATCH` for a large installation.

### Token scope evidence and unresolved targets

Coverage, permissions and runtime conditions for declared App tokens. Unresolved targets remain unknown; a graph connection is not proof of successful credential use.

```cypher
MATCH (repo:Repo)-[:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[declaration:GitHubWorkflowToken]->(token:Asset)
OPTIONAL MATCH (token)-[scope:GitHubTokenGrant|GitHubTokenRepository]->(target)
RETURN repo.name AS repository, workflow.name AS workflow, token.name AS token,
declaration.condition AS condition, declaration.scope AS requested_scope,
coalesce(target.name, 'unresolved') AS target,
coalesce(scope.coverage, 'unknown') AS coverage,
coalesce(scope.evidence, 'declaration') AS evidence,
coalesce(scope.execution, 'unverified') AS execution,
coalesce(scope.permissions, 'unknown') AS permissions
LIMIT 50
```

### App → installation → repository grants

Observed GitHub App installations and repository memberships. Inspect edge coverage; membership does not prove write access or successful token use.

```cypher
MATCH (app:Asset)-[a:GitHubAppInstallation]->(installation:Asset)
MATCH (installation)-[i:GitHubInstallationGrant]->(grant:Asset)
MATCH (grant)-[g:GitHubGrantRepository]->(repo:Repo)
RETURN app, a, installation, i, grant, g, repo
LIMIT 50
```

### Workflow token → another repository

Installation-wide token declarations linked to another observed repository. Potential scope only: source visibility, permissions and execution require review.

```cypher
MATCH (source:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[t:GitHubWorkflowToken]->(token:Asset)
MATCH (token)-[a:GitHubTokenGrant]->(grant:Asset)
MATCH (grant)-[g:GitHubGrantRepository]->(target:Repo)
WHERE source.id <> target.id
RETURN source, w, workflow, t, token, a, grant, g, target
LIMIT 50
```

### Workflow token → explicit repository scope

Current-repository or selected-repository token targets. Narrowing a token does not narrow the App private key supplied to its job.

```cypher
MATCH (repo:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[t:GitHubWorkflowToken]->(token:Asset)
MATCH (token)-[r:GitHubTokenRepository]->(target:Repo)
RETURN repo, w, workflow, t, token, r, target
LIMIT 50
```

### Workflow → cloud role → escalation

Declared workflow identity joined to an observed cloud role and an escalation or assumption edge. Runtime federation and execution are unverified.

```cypher
MATCH (repo:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[f:FederatedAccessAsset]->(role:IamRole)
MATCH (role)-[e:CanEscalateTo|CanAssume]->(target:IamRole)
WHERE workflow.type = 'github_workflow'
RETURN repo, w, workflow, f, role, e, target
ORDER BY target.score DESC
LIMIT 25
```

### Workflow → cloud role → secret

Declared workflow identity joined to a cloud role with modeled secret access. Review trust, runtime conditions and edge evidence before treating it as usable access.

```cypher
MATCH (repo:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[f:FederatedAccessAsset]->(role:IamRole)
MATCH (role)-[s:AccessesSecret]->(secret:Asset)
WHERE workflow.type = 'github_workflow'
RETURN repo, w, workflow, f, role, s, secret
LIMIT 25
```

### Workflow token → repository → deployed service

Potential cross-repository App-token scope joined to a deployed service and its runtime identity. Repository membership alone does not prove code write or deployment permission.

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

### Reusable workflow references

Workflow call declarations, including unresolved external references. A reference does not prove that the callee ran or that inherited secrets were used.

```cypher
MATCH (repo:Repo)-[w:GitHubWorkflow]->(workflow:Asset)
MATCH (workflow)-[c:GitHubWorkflowCall]->(reference:Asset)
RETURN repo, w, workflow, c, reference
LIMIT 50
```


## Internet exposure

### High-risk exposed

Internet-facing assets (any exposure tier; exposed = 1 on a returned asset is confirmed) with graph risk score ≥ 61 — your highest-priority attack surface. Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score).

```cypher
MATCH (a:Asset)-[e:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE a.score >= 61
RETURN a, e
ORDER BY a.score DESC
LIMIT 50
```

### All internet-exposed

Every asset reachable from the internet — your complete external footprint

```cypher
MATCH (a:Asset)-[e:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN a, e
ORDER BY a.score DESC
LIMIT 50
```

### Exposed → high-risk role

Internet-facing assets (any exposure tier; exposed = 1 on a returned asset is confirmed) running as high-risk IAM roles (graph risk score ≥ 70) — the most dangerous combination. Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score).

```cypher
MATCH (a:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (a)-[r:ExecutesAs|HasRole]->(role:IamRole)
WHERE role.score >= 70
RETURN a, r, role
ORDER BY role.score DESC
LIMIT 30
```

### Second ring: reachable assets, not exposed

Assets 1–3 attacker hops from the internet, including entry points that are only possibly exposed (one unverified control in the way). Security groups, which take their members' distance, are left out.

```cypher
MATCH (a:Asset)
WHERE a.internet_hops >= 1 AND a.internet_hops <= 3 AND a.type <> 'security_group'
RETURN a
ORDER BY a.internet_hops, a.score DESC
LIMIT 50
```

### Second ring: reachable identities

IAM roles, users and service accounts 1–3 attacker hops from the internet, typically the identity an exposed workload runs as. Identities are never directly exposed.

```cypher
MATCH (r:IamRole)
WHERE r.internet_hops >= 1 AND r.internet_hops <= 3
RETURN r
ORDER BY r.internet_hops, r.score DESC
LIMIT 50
```

### Second ring: reachable k8s workloads

Pods, deployments and ServiceAccounts 1–3 attacker hops from the internet without being directly exposed, such as a pod behind an exposed Service.

```cypher
MATCH (w:K8sWorkload)
WHERE w.internet_hops >= 1 AND w.internet_hops <= 3
RETURN w
ORDER BY w.internet_hops, w.score DESC
LIMIT 50
```

### Exposure not measured

How many assets, identities and k8s workloads have internet reachability that was not measured, by label and type. Unknown is not the same as safe. A node is unknown when it is reached only past the measured depth (a possible-tier entry point's last move), when its own metadata claims an exposure no exposure edge draws, when it was first seen after the exposure sweep's inventory view (the next sweep measures it), or when the graph was published from an incomplete edge read. A few such rows are normal between sweeps. A resource the graph did not load is unknown too, and has no node to count here.

```cypher
MATCH (a:Asset) WHERE a.internet_hops = -2
RETURN 'Asset' AS label, a.type AS type, count(*) AS n
UNION ALL
MATCH (r:IamRole) WHERE r.internet_hops = -2
RETURN 'IamRole' AS label, r.type AS type, count(*) AS n
UNION ALL
MATCH (w:K8sWorkload) WHERE w.internet_hops = -2
RETURN 'K8sWorkload' AS label, w.type AS type, count(*) AS n
```

## IAM / Privilege escalation

### CIEM escalation paths

Permission-based escalation: CreatePolicyVersion, PassRole, SSM SendCommand, and 60+ more CIEM techniques

```cypher
MATCH (a:IamRole)-[r:CanEscalateTo]->(b:IamRole)
RETURN a, r, b
ORDER BY b.score DESC
LIMIT 50
```

### Roles that can escalate to admin

Roles and users, not admin themselves, with a CIEM escalation or trust-policy step to an AWS principal known to be admin. A principal whose admin signal is unknown (admin_known = 0) is never a target, so the list is a lower bound while any remain. The named query `roles_escalating_to_admin` follows up to two steps.

```cypher
MATCH (a:IamRole)-[r:CanEscalateTo|CanAssume]->(t:IamRole)
WHERE t.admin_known = 1 AND t.is_admin = 1
  AND NOT (a.admin_known = 1 AND a.is_admin = 1)
RETURN a, r, t
ORDER BY a.score DESC
LIMIT 50
```

`is_admin` is CIEM's verdict on an AWS IAM role or user: 1 means an Allow of every action on every
resource that no permissions boundary or SCP narrows and no Deny on a privilege-relevant action
(IAM writes, `iam:PassRole`, `sts:AssumeRole`, Organizations) takes away; a narrow Deny such as a
region lock leaves it 1 and is named in the asset's `admin_denies`. Read it only beside
`admin_known = 1`: an unread policy, boundary or SCP leaves `admin_known = 0`, which is unknown, not
"not admin". `admin_unless_scp = 1` (only beside `admin_known = 0`) marks a role or user whose
policies grant admin while its SCPs were not read: admin unconfirmed, never admin. To list them:
`MATCH (r:IamRole) WHERE r.admin_known = 0 AND r.admin_unless_scp = 1 RETURN r`.

### CIEM + CanAssume chain

Workloads whose role can escalate to or assume another role via CIEM escalation or trust-policy assumption — highest-risk target first

```cypher
MATCH (w:Asset)-[r1:ExecutesAs|HasRole]->(role:IamRole)
MATCH (role)-[r2:CanEscalateTo|CanAssume]->(target:IamRole)
RETURN w, r1, role, r2, target
ORDER BY target.score DESC
LIMIT 30
```

### CanAssume chains

IAM trust policy chains — one role using another as a lateral-movement launchpad

```cypher
MATCH (a:IamRole)-[r:CanAssume]->(b:IamRole)
RETURN a, r, b
ORDER BY b.score DESC
LIMIT 50
```

### Cross-account escalation

Roles assuming other-account roles — trust boundaries crossed across AWS accounts

```cypher
MATCH (a:IamRole)-[r:CanAssume]->(b:IamRole)
WHERE a.account_id <> b.account_id AND b.account_id <> ''
RETURN a, r, b
ORDER BY b.score DESC
LIMIT 50
```

### Workloads as IAM roles

Compute, containers, and serverless running as IAM roles — the machine identity surface

```cypher
MATCH (a:Asset)-[r:ExecutesAs|HasRole]->(role:IamRole)
RETURN a, r, role
ORDER BY role.score DESC
LIMIT 50
```

### High-risk roles

IAM roles with graph risk score ≥ 81 — ranked by findings, escalation paths and neighbouring risk, not by the permissions they hold. Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score).

```cypher
MATCH (r:IamRole)
WHERE r.score >= 81
RETURN r
ORDER BY r.score DESC
LIMIT 50
```

### All IAM users

Every IAM user row in the graph, programmatic-only users included, ordered by graph risk. One row per user per account, so it is not a headcount: Identity → People counts deduplicated console-capable people.

```cypher
MATCH (u:IamRole)
WHERE u.type = 'iam_user'
RETURN u
ORDER BY u.score DESC
LIMIT 50
```

### High-risk IAM users

IAM users with graph risk score ≥ 61 — human identities with detected security issues. Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score).

```cypher
MATCH (u:IamRole)
WHERE u.type = 'iam_user' AND u.score >= 61
RETURN u
ORDER BY u.score DESC
LIMIT 30
```

### IAM users → role chains

Human users who can assume roles — map the privilege escalation paths from human access

```cypher
MATCH (u:IamRole)-[r:CanAssume]->(role:IamRole)
WHERE u.type = 'iam_user'
RETURN u, r, role
ORDER BY role.score DESC
LIMIT 50
```

### Roles anyone can assume

AWS roles whose trust policy admits a wildcard principal with no condition pinning the caller, or GitHub or Google OIDC whose subject condition is missing or a wildcard (for GitHub, a repo pattern with no literal owner).

```cypher
MATCH (r:IamRole)
WHERE r.trust_entry = 'public'
RETURN r
ORDER BY r.score DESC
LIMIT 50
```

### Public-trust roles that can escalate

Roles anyone can assume that also carry open privilege-escalation findings, most techniques first.

```cypher
MATCH (r:IamRole)
WHERE r.trust_entry = 'public' AND r.privesc_count > 0
RETURN r
ORDER BY r.privesc_count DESC, r.score DESC
LIMIT 50
```

### Identities with the most escalation techniques

IAM roles, users, groups and service accounts ranked by their number of open privilege-escalation findings.

```cypher
MATCH (r:IamRole)
WHERE r.privesc_count > 0
RETURN r
ORDER BY r.privesc_count DESC, r.score DESC
LIMIT 30
```

### People who federate into an escalating role

People whose email is an OIDC subject in a role's trust policy, where that role can escalate to another role.

```cypher
MATCH (h:Asset)-[f:FederatedAccessAsset]->(r:IamRole)-[e:CanEscalateTo]->(t:IamRole)
WHERE h.type = 'human_identity'
RETURN h, f, r, e, t
LIMIT 50
```

## OIDC / CI-CD

### Repos with cloud access

GitHub Actions and CI/CD pipelines that can assume cloud roles via OIDC federation

```cypher
MATCH (repo:Repo)-[f:FederatedAccess]->(role:IamRole)
RETURN repo, f, role
ORDER BY role.score DESC
LIMIT 50
```

### GCP Workload Identity

Repos federating into GCP service accounts via Workload Identity Federation

```cypher
MATCH (repo:Repo)-[f:FederatedAccess]->(sa:IamRole)
WHERE sa.type = 'gcp_service_account' OR sa.provider = 'gcp'
RETURN repo, f, sa
ORDER BY sa.score DESC
LIMIT 50
```

### Repos → roles their CI assumes

Repos whose GitHub Actions workflows assume AWS roles / GCP SAs, from workflow config (not just trust policies): the repo's own federated_access link, and the link of a workflow it holds (GitHubWorkflow → FederatedAccessAsset). provenance carries every source of the link, e.g. gh_workflow+trust_policy.

```cypher
MATCH (r:Repo)-[e:FederatedAccess]->(role:IamRole)
WHERE e.provenance CONTAINS 'gh_workflow'
RETURN r.name AS repo, role.name AS role, e.provenance AS source
UNION
MATCH (r:Repo)-[:GitHubWorkflow]->(w:Asset)-[e:FederatedAccessAsset]->(role:IamRole)
WHERE w.type = 'github_workflow' AND e.provenance CONTAINS 'gh_workflow'
RETURN r.name AS repo, role.name AS role, e.provenance AS source
```

A role whose trust policy also admits the repository keeps one edge with both derivations merged:
`provenance` reads `gh_workflow+trust_policy` (or `gh_workflow+live+trust_policy`) and the edge keeps
the workflow's `workflow_path` and `evidence`, so the `CONTAINS` match finds it. A partial correlate (one
connector's sync) re-derives the link from one rule only, and keeps the other derivation's provenance from
the stored row rather than overwriting it. A workflow's own link to the role (`FederatedAccessAsset`, from the
workflow node) is matched too.

### OIDC → role → escalation target

CI/CD pipelines whose role can escalate to or assume another role — via permission-based escalation (PassRole/AssumeRole) or trust-policy assumption — highest-risk target first

```cypher
MATCH (repo:Repo)-[f:FederatedAccess]->(role:IamRole)
MATCH (role)-[c:CanEscalateTo|CanAssume]->(target:IamRole)
RETURN repo, f, role, c, target
ORDER BY target.score DESC
LIMIT 30
```

### Repos federating into roles anyone can assume

Repos linked by OIDC federation to a role whose trust policy is public, so callers other than that repo can assume the role too.

```cypher
MATCH (repo:Repo)-[f:FederatedAccess]->(r:IamRole)
WHERE r.trust_entry = 'public'
RETURN repo, f, r
LIMIT 50
```

## Attack chains

### Internet → workload → IAM → escalation target

End-to-end attack path: internet entry point (any exposure tier; exposed = 1 on a returned asset is confirmed) through an IAM role that can escalate to or assume another role — highest-risk target first. Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score).

```cypher
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[r1:ExecutesAs|HasRole]->(role:IamRole)
MATCH (role)-[r2:CanEscalateTo|CanAssume]->(target:IamRole)
RETURN entry, r1, role, r2, target
ORDER BY target.score DESC
LIMIT 25
```

### Exposed assets and their neighbours

Internet-facing assets (any exposure tier; exposed = 1 on a returned asset is confirmed) and the assets one hop away from them, highest graph risk score first. Ranked by score, not by neighbour count: blast_radius_deep counts what each reaches. Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score).

```cypher
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[r:ConnectedViaSG|ExecutesAs|HasRole|Accesses|DnsPointsTo|ProtectedBy|Binds]->(reached)
RETURN entry, r, reached
ORDER BY entry.score DESC
LIMIT 30
```

### Confirmed-exposed workloads running as an escalating identity

Cloud workloads (EC2, Lambda, ECS and the like) with confirmed direct internet exposure that run as an identity with open privilege-escalation findings. Unlike the escalation-path questions it needs no escalation edge, so self-escalation techniques count, and unlike the high-risk-role question it does not depend on the graph risk score.

```cypher
MATCH (a:Asset {exposed: 1})-[r:ExecutesAs|HasRole]->(role:IamRole)
WHERE role.privesc_count > 0
RETURN a, r, role
ORDER BY role.privesc_count DESC, a.score DESC
LIMIT 50
```

## Supply chain

### Repos → exposed K8s

GitHub repos deploying directly to internet-exposed Kubernetes workloads (any exposure tier; exposed = 1 on a returned asset is confirmed)

```cypher
MATCH (r:Repo)-[d:DeploysTo]->(w:K8sWorkload)
MATCH (w)-[:ExposedToInternetK8sWorkload]->(:Asset {id: 'internet'})
RETURN r, d, w
ORDER BY w.score DESC
LIMIT 40
```

### Repos → exposed services

Repos deploying to internet-exposed ECS, Lambda, or Cloud Run services (any exposure tier; exposed = 1 on a returned asset is confirmed)

```cypher
MATCH (r:Repo)-[d:DeploysToService]->(s:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN r, d, s
ORDER BY s.score DESC
LIMIT 40
```

### Full supply chain attack path

Repo → deploy → exposed workload → IAM role — the complete supply chain attack surface

```cypher
MATCH (repo:Repo)-[d:DeploysTo]->(w:K8sWorkload)-[x:ExecutesAsK8sWorkload]->(role:IamRole)
RETURN repo, d, w, x, role
ORDER BY role.score DESC
LIMIT 30
```

It needs a Kubernetes connector; without one the Graph page leaves it out of the quick starts.

### Repos with IAM exposure

All repos with IAM role exposure via deployment pipelines

```cypher
MATCH (r:Repo)-[:DeploysTo]->(w:K8sWorkload)
MATCH (w)-[:ExecutesAsK8sWorkload]->(role:IamRole)
RETURN r, w, role
ORDER BY role.score DESC
LIMIT 40
```

### Internet-reachable pods running KEV images

Pods within 3 attacker hops of the internet running a container image with a known-exploited (CISA KEV) vulnerability.

```cypher
MATCH (w:K8sWorkload)-[ri:RunsImage]->(img:Asset)
WHERE img.has_kev = 1 AND w.internet_hops >= 0 AND w.internet_hops <= 3
RETURN w, ri, img
ORDER BY w.internet_hops, img.score DESC
LIMIT 50
```

### Internet-reachable services running KEV images

ECS and Cloud Run services within 3 attacker hops of the internet running a container image with a known-exploited (CISA KEV) vulnerability.

```cypher
MATCH (svc:Asset)-[ri:RunsImageAsset]->(img:Asset)
WHERE img.has_kev = 1 AND svc.internet_hops >= 0 AND svc.internet_hops <= 3
RETURN svc, ri, img
ORDER BY svc.internet_hops, img.score DESC
LIMIT 50
```

## Kubernetes

### Exposed K8s workloads

Pods and deployments a public LoadBalancer Service selects, and public-class ingresses. The exposure lands on the workload the Service routes to, not on the Service.

```cypher
MATCH (w)-[e:ExposedToInternet|ExposedToInternetK8sWorkload]->(i:Asset {id: 'internet'})
WHERE w.type IN ['k8s_ingress', 'k8s_pod', 'k8s_deployment']
RETURN w, e, i
ORDER BY w.score DESC
LIMIT 40
```

It needs a Kubernetes connector; without one the Graph page leaves it out of the quick starts.

### K8s workloads → IAM roles

Pods and deployments running as cloud IAM roles via IRSA or Workload Identity

```cypher
MATCH (w:K8sWorkload)-[e:ExecutesAsK8sWorkload]->(role:IamRole)
RETURN w, e, role
ORDER BY role.score DESC
LIMIT 50
```

### Exposed K8s → IAM escalation

Exposed pods (any exposure tier; exposed = 1 on a returned asset is confirmed) whose cloud role can escalate to or assume another role — highest-risk target first. Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score).

```cypher
MATCH (w:K8sWorkload)-[:ExecutesAsK8sWorkload]->(role:IamRole)
MATCH (role)-[:CanEscalateTo|CanAssume]->(target:IamRole)
MATCH (w)-[:ExposedToInternetK8sWorkload]->(:Asset {id: 'internet'})
RETURN w, role, target
ORDER BY target.score DESC
LIMIT 30
```

### Pods running as cluster-admin

Pods whose ServiceAccount a ClusterRoleBinding binds to the cluster-admin ClusterRole. A namespaced RoleBinding to cluster-admin grants it in one namespace only and is not listed.

```cypher
MATCH (p:K8sWorkload)-[x:ExecutesAsK8sServiceAccount]->(sa:K8sWorkload)
      -[b1:BindsK8sWorkload]->(b:Asset)-[b2:Binds]->(cr:Asset)
WHERE b.type = 'k8s_cluster_role_binding' AND cr.type = 'k8s_cluster_role' AND cr.name = 'cluster-admin'
RETURN p, x, sa, b1, b, b2, cr
LIMIT 50
```

### Internet-reachable pods with cluster-admin

Pods on an internet path (behind a public LoadBalancer, or within 3 attacker hops) whose ServiceAccount holds cluster-admin through a ClusterRoleBinding.

```cypher
MATCH (p:K8sWorkload)-[x:ExecutesAsK8sServiceAccount]->(sa:K8sWorkload)
      -[b1:BindsK8sWorkload]->(b:Asset)-[b2:Binds]->(cr:Asset)
WHERE b.type = 'k8s_cluster_role_binding' AND cr.type = 'k8s_cluster_role' AND cr.name = 'cluster-admin'
  AND p.internet_hops >= 0 AND p.internet_hops <= 3
RETURN p, x, sa, b1, b, b2, cr
ORDER BY p.internet_hops
LIMIT 50
```

### Internet-reachable pods → cloud role through their ServiceAccount

Pods within 3 attacker hops of the internet whose ServiceAccount maps to a cloud identity: EKS IRSA (trust-verified, or by annotation when the trust policy could not be read) or GKE Workload Identity. One row per pod and identity; e is the federation link when there is one, else the executes_as link, and via names every kind of link.

```cypher
MATCH (p:K8sWorkload)-[x:ExecutesAsK8sServiceAccount]->(sa:K8sWorkload)
      -[e:ExecutesAsK8sWorkload|FederatedAccessK8sWorkload]->(r:IamRole)
WHERE p.internet_hops >= 0 AND p.internet_hops <= 3
WITH p, x, sa, r, collect(e) AS links
RETURN p, x, sa, r,
  list_extract(list_concat(list_filter(links, l -> label(l) = 'FederatedAccessK8sWorkload'),
    list_filter(links, l -> label(l) <> 'FederatedAccessK8sWorkload')), 1) AS e,
  list_sort(list_distinct(list_transform(links, l -> label(l)))) AS via
ORDER BY r.score DESC
LIMIT 50
```

## Data

### Public stores holding sensitive data

Public or possibly-public storage (2 = a public policy, ACL or IAM binding; 1 = a publicly accessible database or an unlocked bucket) whose name or tags suggest PII, financial, credential, health or card data. Check c.confidence.

```cypher
MATCH (s:Asset)-[c:ContainsData]->(d:DataClass)
WHERE s.public_tier IN [1, 2] AND d.classification <> 'internal'
RETURN s, c, d
ORDER BY s.public_tier DESC, s.score DESC
LIMIT 50
```

### Unencrypted stores holding sensitive data

S3 buckets and RDS instances observed unencrypted at rest whose name or tags suggest sensitive data. In practice mostly RDS: S3 has encrypted new objects by default since January 2023. Stores whose encryption was not observed are left out.

```cypher
MATCH (s:Asset)-[c:ContainsData]->(d:DataClass)
WHERE s.encrypted = 0 AND d.classification <> 'internal'
RETURN s, c, d
ORDER BY s.score DESC
LIMIT 50
```

### Public and unencrypted stores

Storage that is public or possibly public and observed unencrypted at rest, whatever data it holds.

```cypher
MATCH (s:Asset)
WHERE s.public_tier IN [1, 2] AND s.encrypted = 0
RETURN s
ORDER BY s.public_tier DESC, s.score DESC
LIMIT 50
```

### Store exposure unknown

Storage whose name or tags suggest sensitive data but whose public exposure could not be read. Unknown is not the same as private.

```cypher
MATCH (s:Asset)-[c:ContainsData]->(d:DataClass)
WHERE s.public_tier = 3 AND d.classification <> 'internal'
RETURN s, c, d
ORDER BY s.score DESC
LIMIT 50
```

## Permissions & Secrets

### Roles that can read secrets

IAM roles with access to Secrets Manager, SSM Parameter Store, or GCP Secret Manager

```cypher
MATCH (r:IamRole)-[s:AccessesSecret]->(secret:Asset)
RETURN r, s, secret
ORDER BY r.score DESC
LIMIT 50
```

### Exposed workload → role → secret

Internet-exposed compute (any exposure tier; exposed = 1 on a returned asset is confirmed) that can read secrets via its IAM role — data exfiltration path

```cypher
MATCH (w:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (w)-[:ExecutesAs|HasRole]->(r:IamRole)
MATCH (r)-[:AccessesSecret]->(secret:Asset)
RETURN w, r, secret
ORDER BY w.score DESC
LIMIT 30
```

### People who can read secrets

People whose email is an OIDC subject in a role's trust policy, where that role can read a secret.

```cypher
MATCH (h:Asset)-[f:FederatedAccessAsset]->(r:IamRole)-[s:AccessesSecret]->(sec:Asset)
WHERE h.type = 'human_identity'
RETURN h, f, r, s, sec
LIMIT 50
```

## Blast radius

### Highest-risk exposed assets

Internet-exposed assets (any exposure tier; exposed = 1 on a returned asset is confirmed) with graph risk score ≥ 50, highest first. Ranked by score, not by blast radius: blast_radius_deep counts what each reaches. Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score).

```cypher
MATCH (n:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE n.score >= 50
RETURN n
ORDER BY n.score DESC
LIMIT 20
```

## Network

### Security groups open to 0.0.0.0/0

Security groups whose ingress admits 0.0.0.0/0 or ::/0 on a port a posture check reports (the aws-sg-open-* checks and the world-open admin-port check), attached or not, with the assets they protect. The same set as those posture findings; a group open only on TCP 80/443 is not listed.

```cypher
MATCH (sg:Asset {type: 'security_group'})
WHERE sg.public_tier = 1
OPTIONAL MATCH (a:Asset)-[c:ConnectedViaSG]->(sg)
RETURN sg, c, a
ORDER BY sg.score DESC
LIMIT 500
```

## DNS

### DNS resolution chains

DNS records and what they resolve to — track your external DNS footprint

```cypher
MATCH (d:Asset)-[r:DnsPointsTo]->(t:Asset)
RETURN d, r, t
ORDER BY t.score DESC
LIMIT 50
```

### DNS → exposed targets

DNS records pointing to internet-exposed assets (any exposure tier; exposed = 1 on a returned asset is confirmed) — your externally-resolvable attack surface

```cypher
MATCH (d:Asset)-[r:DnsPointsTo]->(target:Asset)
MATCH (target)-[:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN d, r, target
ORDER BY target.score DESC
LIMIT 40
```

## Load balancers

### IaC-orphan LBs

Internet-exposed load balancers (any exposure tier; exposed = 1 on a returned asset is confirmed) not deployed-to by any source repo — no IaC ownership, potential dead weight. Load balancers are possible-tier until a path evaluator proves them, so most return with exposed = 0.

```cypher
MATCH (lb:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE lb.type IN ['load_balancer', 'gcp_forwarding_rule', 'network_load_balancer']
OPTIONAL MATCH (repo:Repo)-[:DeploysToService]->(lb)
WITH lb, count(repo) AS owners
WHERE owners = 0
RETURN lb
ORDER BY lb.score DESC
LIMIT 50
```

### Zombie LBs

DNS resolves to them, internet-exposed (any exposure tier; exposed = 1 on a returned asset is confirmed), but no IaC repo owns them and no SG protection — scanner-only traffic

```cypher
MATCH (dns:Asset)-[p:DnsPointsTo]->(lb:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE lb.type IN ['load_balancer', 'gcp_forwarding_rule', 'network_load_balancer']
OPTIONAL MATCH (r:Repo)-[:DeploysToService]->(lb)
WITH dns, p, lb, count(r) AS deployers
WHERE deployers = 0
OPTIONAL MATCH (lb)-[:ProtectedBy]->(waf:Asset)
WITH dns, p, lb, count(waf) AS protections
WHERE protections = 0
RETURN dns, p, lb
ORDER BY lb.score DESC
LIMIT 50
```

## SSO / Access

### Blast radius of a group

Which permission sets a group holds and which accounts they reach

```cypher
MATCH (g:\`Group\` {name: 'Cloud Admins'})-[:AssignedTo]->(ps:PermissionSet)-[:GrantsAccessTo]->(a:CloudAccount)
RETURN g, ps, a
```

### People ranked by admin reach

Okta users ranked by how many AWS accounts they hold admin on, through an Okta group matched by name to an Identity Center group.

```cypher
MATCH (h:Asset)-[:MemberOf]->(:`Group`)-[:MemberOfGroup]->(:`Group`)
      -[:AssignedTo]->(:PermissionSet)-[:GrantsAdmin]->(acct:CloudAccount)
RETURN h.name AS person, count(DISTINCT acct.id) AS admin_accounts, collect(DISTINCT acct.name) AS accounts
ORDER BY admin_accounts DESC, person
LIMIT 100
```

### Admin reach per account

AWS accounts ranked by how many Okta users hold admin on them, through an Okta group matched by name to an Identity Center group.

```cypher
MATCH (h:Asset)-[:MemberOf]->(:`Group`)-[:MemberOfGroup]->(:`Group`)
      -[:AssignedTo]->(:PermissionSet)-[:GrantsAdmin]->(acct:CloudAccount)
RETURN acct.id AS account_id, acct.name AS account, count(DISTINCT h.id) AS admins
ORDER BY admins DESC, account_id
LIMIT 50
```

### Okta users who are cloud admins

Okta users, their Okta group matched by name to an Identity Center group, and the accounts where that group's permission set grants admin.

```cypher
MATCH (h:Asset)-[m:MemberOf]->(og:`Group`)-[mg:MemberOfGroup]->(g:`Group`)
      -[a:AssignedTo]->(ps:PermissionSet)-[ga:GrantsAdmin]->(acct:CloudAccount)
RETURN h, m, og, mg, g, a, ps, ga, acct
LIMIT 100
```

## IaC / Ownership

### k8s workloads → owning repo (from manifests)

Live k8s workloads and the repo whose manifest declares them, with match confidence.

```cypher
MATCH (w:K8sWorkload)-[e:DefinedInK8sWorkload]->(r:Repo)
RETURN w.name AS workload, w.type AS kind, r.name AS repo, e.confidence AS confidence, e.provenance AS provenance
ORDER BY confidence DESC, repo
```

### k8s services → owning repo (from manifests)

Live k8s Services declared in a repo's manifests.

```cypher
MATCH (s:Asset)-[e:DefinedInAsset]->(r:Repo)
WHERE s.type = 'k8s_service'
RETURN s.name AS service, r.name AS repo, e.confidence AS confidence
ORDER BY repo
```

### internet-exposed workloads and who defines them

Exposed k8s workloads (any exposure tier; exposed = 1 on a returned asset is confirmed) joined to the repo that declares them — triage 'who fixes this?'.

```cypher
MATCH (w:K8sWorkload)-[:DefinedInK8sWorkload]->(r:Repo)
MATCH (w)-[:ExposedToInternetK8sWorkload]->(:Asset {id: 'internet'})
RETURN w.name AS workload, r.name AS repo
ORDER BY workload
```

### IAM roles → owning repo

IAM roles declared in a repo (Terraform state, or the role's ARN written in repo text), tied to the repo that declares them

```cypher
MATCH (role:IamRole)-[e:DefinedInIamRole]->(r:Repo)
RETURN role.name AS role, r.name AS repo, e.confidence AS confidence, e.provenance AS source
ORDER BY repo LIMIT 200
```

### Terraform-managed resources → owning repo

Live resources whose Terraform (S3 state) declares them, tied to the owning repo (authoritative, high confidence)

```cypher
MATCH (a)-[e:DefinedInAsset|DefinedInIamRole]->(r:Repo)
WHERE e.provenance = 'iac_terraform'
RETURN a.name AS resource, a.type AS type, r.name AS repo, e.confidence AS confidence
ORDER BY repo LIMIT 200
```

### Exposed assets no repo declares

Internet-facing resources (any exposure tier; exposed = 1 on a returned asset is confirmed) of a type Vulngraph can tie to Terraform state or a manifest, but that no repository declares. It needs Terraform state or manifest ingest configured; without it every exposed asset of these types is listed. EC2 instances and security groups are never tied to a repo, so they are left out; exposed k8s workloads carry their own label.

```cypher
MATCH (a:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE a.type IN ['api_gateway', 'azure_function', 'azure_sql_database', 'azure_sql_server', 'azure_storage_account',
    'azure_webapp', 'cloud_function', 'cloudrun_service', 'cloudsql_instance', 'container_image', 'dynamodb_table',
    'ecs_service', 'elasticache_cluster', 'gce_instance', 'gcp_forwarding_rule', 'k8s_service', 'lambda_function',
    'load_balancer', 'rds_instance', 's3_bucket', 'secretsmanager_secret', 'ssm_parameter']
  AND NOT (a)-[:DefinedInAsset]->(:Repo)
RETURN a
ORDER BY a.score DESC
LIMIT 50
```
