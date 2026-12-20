# GitHub, Okta, Google Workspace and Azure connector permissions

These connectors store a credential in Vulngraph (encrypted under
`GRAPH_SECRET_KEY`, [deploy/README.md](../../deploy/README.md#connector-credential-encryption)).
Every call their collectors make is a read, but the stored credential is only as
narrow as what you grant it: a token that can write keeps that power in the
database, whatever Vulngraph does with it. Grant the minimum below.

## GitHub App

The connector authenticates as a GitHub App (`app_id`, `installation_id`,
`private_key_pem`). It asks for an installation token without narrowing it, so
the token carries every permission the App has: the App's permission list is
the ceiling. Create a dedicated App with only these, all **read-only**:

| Permission (repository) | Calls (`internal/collect/github`) | Backs |
|---|---|---|
| Metadata: read (always granted) | `GET /installation/repositories` (`github.go`) | the repository inventory |
| Contents: read | `GET /repos/{repo}/git/trees/{branch}`, `GET /repos/{repo}/contents/{path}` (`iac.go`, `k8s_ingest.go`, `repository_sources.go`, `workflow_visibility.go`, `identity_harvest.go`, whose fetched files `image_harvest.go` also scans, `tfstate_ingest.go`); GraphQL `repository { object(expression: "HEAD:<path>") }` (`codeowners.go`); `GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report` and `fetch-report/{sbom_uuid}` (`sbom_report.go`; temporary downloads omit credentials) | IaC checks, k8s manifest and workflow federation joins, CODEOWNERS ownership, declared identities and images, Terraform backends, SBOM packages |
| Administration: read | GraphQL `repository { defaultBranchRef { branchProtectionRule { id } } }` (`branchprotection.go`) | default-branch protection. The collector reads it only when the installation token carries Administration: read or write; without it nothing is asked, and every repo's branch protection, rulesets and review rule are unknown, never unprotected and never a finding |
| Administration: read | GraphQL `repository { defaultBranchRef { branchProtectionRule { requiresApprovingReviews requiredApprovingReviewCount requiresCodeOwnerReviews dismissesStaleReviews requireLastPushApproval isAdminEnforced allowsForcePushes requiresStatusChecks bypassPullRequestAllowances { totalCount } } rules { nodes { type repositoryRuleset { enforcement bypassActors { totalCount } } parameters { ... on PullRequestParameters { requiredApprovingReviewCount requireCodeOwnerReview dismissStaleReviewsOnPush requireLastPushApproval } } } } } }` (`reviewrequirement.go`) | whether the default branch requires an approving review by people, from branch protection and the active rulesets with no bypass actor that apply to it ([ADR 107](../adr/107-code-fix-pull-requests.md)). The same read also records which rule types are active on the branch and how many bypass actors those rulesets have, so `github-no-branch-protection` is not raised for a branch an active ruleset protects. From the same read the collector derives the keys the review, force-push, status-check and bypass-actor checks read, each written only when the read settles it. The same grant as above: no new permission. Without it a repo's `review_required` is `unknown`, and a code fix there waits for a person's approval in Vulngraph |
| Administration: read | GraphQL `repository { hasVulnerabilityAlertsEnabled isSecurityPolicyEnabled deployKeys(first: 10) { totalCount pageInfo { hasNextPage } nodes { readOnly } } }`, 100 repositories per query (`repo_settings.go`) | Dependabot alerts, security policy and deploy-key write access (`github-repo-no-dependabot-alerts`, `github-repo-no-security-policy`, `github-repo-write-deploy-key`). Needs the same Administration: read as above and no new permission; without it nothing is asked. A field GitHub returns as null or refuses leaves its key out, and a deploy-key count is written only when all keys fit in the 10 read. Each query asks for 1,000 nodes (100 repositories x 10 keys), about 1 point of the 5,000 per hour by GitHub's documented formula (a static estimate, not yet measured with `rateLimit { cost }`); it is a separate query from the branch batches, so it adds one GraphQL request per 100 repositories |
| Administration: read | `GET /repos/{owner}/{repo}`, one request per non-archived repository, 8 at a time (`repo_settings.go`) | secret scanning and push protection from `security_and_analysis` (`github-repo-no-secret-scanning`, `github-repo-no-push-protection`). GitHub returns that object only to a caller who can administer the repository; where it is missing or not `enabled` or `disabled` the keys are left out. This adds N requests per sweep: set `repo_security_settings` to `off` in the connector configuration (any case) to skip it. `allow_forking` is read from the repository listing already fetched and adds no request |
| Pull requests: read | `GET /repos/{repo}/pulls/{n}`, `GET /repos/{repo}/pulls/{n}/files` (at most 3 pages of 100 files) and `GET /repos/{repo}/pulls?state=open` (at most 3 pages of 100, only for repos with an outstanding tag, [ADR 108](../adr/108-code-fix-tags-and-precedents.md); GitHub lists the list endpoint at Pull requests: read with no additional permission) (`pullrequest.go`) | the pull request an agent linked to a finding: its state, merge and changed files, read with an installation token limited to this permission on that one repo. Read-only. Without it `link_pull_request` refuses with the reason; the plan and the review observation do not need it. Vulngraph never opens, edits or merges a pull request |
| Code scanning alerts: read | `GET /orgs/{org}/code-scanning/alerts`, `GET /repos/{repo}/code-scanning/alerts` (`ghas.go`, `ghas_closed.go`) | code-scanning findings |
| Secret scanning alerts: read | `GET /orgs/{org}/secret-scanning/alerts`, `GET /repos/{repo}/secret-scanning/alerts` (`ghas.go`, `ghas_closed.go`) | leaked-secret findings and GitHub's validity verdict |

No organization or account permissions are needed for the repository inventory
above. `GET /orgs/{org}/installation` (`resolve.go`) and the token exchange
authenticate as the App itself. Install the App only on the repositories you want
inventoried.

For **other App installations in the organization**, also grant **organization
Administration: read**. This is distinct from repository Administration:
`app_inventory.go` calls `GET /orgs/{org}/installations`, whose
[installation-token permission requirement is documented by GitHub](https://docs.github.com/en/rest/orgs/orgs#list-app-installations-for-an-organization).
Without it, that enumeration remains unknown, and the checks over third-party Apps (`github-app-third-party-admin-permission`, `github-app-all-repos-write`, `github-app-suspended-installed`) have nothing to read and raise no finding. Reading installation metadata does
not grant access to another App's selected repository list; those memberships can
remain unknown even with this permission. The connector never exchanges a token
for another installation.

See [GitHub investigations](../queries.md#github-apps-and-workflows) for App grants,
workflow token scopes and the conditions required to emit potential-path findings.

## Okta

The connector stores an SSWS API token (`api_token`). An Okta API token carries
the admin role of the user who created it, so a token minted by a Super
Administrator can write anything in the org. Create a dedicated Okta user, give
it only the **Read-Only Administrator** role, sign in as that user and create
the token there. The collector (`internal/collect/okta`) only sends GETs:

| Call | Backs |
|---|---|
| `GET /api/v1/users?filter=status eq "ACTIVE"` (`okta.go`) | human identities |
| `GET /api/v1/groups`, `GET /api/v1/groups/{id}/users` (`okta.go`) | group membership |
| `GET /api/v1/users/{id}/factors` (`factors.go`) | MFA enrolment per user |
| `GET /api/v1/policies?type=...`, `GET /api/v1/policies/{id}/rules` (`policies.go`) | MFA enrolment and authentication policy checks |

Okta revokes a token that goes unused for 30 days, and a token stops working
when its creating user is deactivated: offboarding that user breaks the
connector, so keep the user a service account rather than a person.

## Google Workspace

The connector stores a service-account key (`service_account_json`) with
domain-wide delegation and impersonates `admin_email`. The collector
(`internal/collect/google`) requests one scope,
`https://www.googleapis.com/auth/admin.directory.user.readonly`, and calls only
`GET admin.googleapis.com/admin/directory/v1/users`.

- In the Admin console (Security → Access and data control → API controls →
  Domain-wide delegation), authorize the service account's client ID for that
  one scope and nothing else. The delegation list, not Vulngraph, is the
  ceiling: any scope listed there can be requested with the stored key.
- Impersonate a dedicated admin whose role grants only the Users read
  privilege, not a Super Admin.
- The service account needs no Google Cloud IAM roles for this.

## Azure

[azure-permissions.md](azure-permissions.md) lists every call. In short:
`Reader` on each subscription plus the read-only Microsoft Graph application
permissions it names. Do not grant `Contributor` or any write role to the
collection identity; remediation uses a separate `execute_client_id` credential, only
after a person approves it
([security-hardening.md](../security-hardening.md#connectors-and-remediation)).
Prefer workload identity over a stored client secret, and if you use a secret,
give it an expiry.
