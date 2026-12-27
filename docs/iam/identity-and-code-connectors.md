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
the ceiling. Create a dedicated App with exactly these repository permissions,
all **read-only**: Metadata, Contents, Administration, Code scanning alerts and
Secret scanning alerts. Grant no write permission and no Dependabot alerts
permission (whether Dependabot alerts are switched on is read with
Administration: read):

| Permission (repository) | Calls (`internal/collect/github`) | Backs |
|---|---|---|
| Metadata: read (always granted) | `GET /installation/repositories` (`github.go`) | the repository inventory |
| Contents: read | `GET /repos/{repo}/git/trees/{branch}`, `GET /repos/{repo}/contents/{path}` (`iac.go`, `k8s_ingest.go`, `repository_sources.go`, `workflow_visibility.go`, `identity_harvest.go`, whose fetched files `image_harvest.go` also scans, `tfstate_ingest.go`); GraphQL `repository { object(expression: "HEAD:<path>") }` (`codeowners.go`); `GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report` and `fetch-report/{sbom_uuid}` (`sbom_report.go`; temporary downloads omit credentials); `GET /search/commits?q=hash:{prefix} org:{owner}`, at most 20 a sweep, 2.1 seconds apart, none while the repository listing is partial (`image_commit.go`; GitHub requires a prefix of at least 7 characters and leaves forks out) | IaC checks, k8s manifest and workflow federation joins, CODEOWNERS ownership, declared identities and images, Terraform backends, SBOM packages, images linked by a tag that is a commit |
| Administration: read | GraphQL `repository { defaultBranchRef { branchProtectionRule { id } } }` (`branchprotection.go`) | default-branch protection. The collector reads it only when the installation token carries Administration: read or write; without it nothing is asked, and every repo's branch protection, rulesets and review rule are unknown, never unprotected and never a finding |
| Administration: read | GraphQL `repository { defaultBranchRef { branchProtectionRule { requiresApprovingReviews requiredApprovingReviewCount requiresCodeOwnerReviews dismissesStaleReviews requireLastPushApproval isAdminEnforced allowsForcePushes requiresStatusChecks bypassPullRequestAllowances { totalCount } } rules { nodes { type repositoryRuleset { enforcement bypassActors { totalCount } } parameters { ... on PullRequestParameters { requiredApprovingReviewCount requireCodeOwnerReview dismissStaleReviewsOnPush requireLastPushApproval } } } } } }` (`reviewrequirement.go`) | whether the default branch requires an approving review by people, from branch protection and the active rulesets with no bypass actor that apply to it ([ADR 107](../adr/107-code-fix-pull-requests.md)). The same read also records which rule types are active on the branch and how many bypass actors those rulesets have, so `github-no-branch-protection` is not raised for a branch an active ruleset protects. From the same read the collector derives the keys the review, force-push, status-check and bypass-actor checks read, each written only when the read settles it. The same grant as above: no new permission. Without it a repo's `review_required` is `unknown`, and a code fix there waits for a person's approval in Vulngraph |
| Administration: read | GraphQL `repository { hasVulnerabilityAlertsEnabled isSecurityPolicyEnabled deployKeys(first: 10) { totalCount pageInfo { hasNextPage } nodes { readOnly } } }`, 100 repositories per query (`repo_settings.go`) | whether Dependabot alerts are enabled (not the alerts themselves), security policy and deploy-key write access (`github-repo-no-dependabot-alerts`, `github-repo-no-security-policy`, `github-repo-write-deploy-key`). Needs the same Administration: read as above and no new permission; without it nothing is asked. A field GitHub returns as null or refuses leaves its key out, and a deploy-key count is written only when all keys fit in the 10 read. Each query asks for 1,000 nodes (100 repositories x 10 keys), about 1 point of the 5,000 per hour by GitHub's documented formula (a static estimate, not yet measured with `rateLimit { cost }`); it is a separate query from the branch batches, so it adds one GraphQL request per 100 repositories |
| Administration: read | `GET /repos/{owner}/{repo}`, one request per non-archived repository, 8 at a time (`repo_settings.go`) | secret scanning, push protection and GitHub Code Security (`code_security`, or `advanced_security` where only that is reported) from `security_and_analysis` (`github-repo-no-secret-scanning`, `github-repo-no-push-protection`; Code Security decides whether a private repository's code-scanning alerts can read `read`). GitHub returns that object only to a caller who can administer the repository; where it is missing or not `enabled` or `disabled` the keys are left out. This adds N requests per sweep: set `repo_security_settings` to `off` in the connector configuration (any case) to skip it. `allow_forking` is read from the repository listing already fetched and adds no request |
| Code scanning alerts: read | `GET /orgs/{org}/code-scanning/alerts`, `GET /repos/{repo}/code-scanning/alerts` (`ghas.go`, `ghas_closed.go`) | code-scanning findings. Without it GitHub answers 403 "Resource not accessible by integration": see [a missing alerts permission](#a-missing-alerts-permission) |
| Secret scanning alerts: read | `GET /orgs/{org}/secret-scanning/alerts`, `GET /repos/{repo}/secret-scanning/alerts` (`ghas.go`, `ghas_closed.go`) | leaked-secret findings and GitHub's validity verdict. Without it GitHub answers 403 "Resource not accessible by integration": see [a missing alerts permission](#a-missing-alerts-permission) |

Optional, only for agents that link a code-fix pull request (`link_pull_request`):

| Permission (repository) | Calls (`internal/collect/github`) | Backs |
|---|---|---|
| Pull requests: read | `GET /repos/{repo}/pulls/{n}`, `GET /repos/{repo}/pulls/{n}/files` (at most 3 pages of 100 files) and `GET /repos/{repo}/pulls?state=open` (at most 3 pages of 100, only for repos with an outstanding tag, [ADR 108](../adr/108-code-fix-tags-and-precedents.md); GitHub lists the list endpoint at Pull requests: read with no additional permission) (`pullrequest.go`) | the pull request an agent linked to a finding: its state, merge and changed files, read with an installation token limited to this permission on that one repo. Read-only. Without it `link_pull_request` refuses with the reason; the plan and the review observation do not need it. Vulngraph never opens, edits or merges a pull request |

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

### A missing alerts permission

A 403 from an alert listing is one of three answers, and only two of them say a
repository has no alerts:

| GitHub's answer | Read as | The sync |
|---|---|---|
| 404, or a 403 saying the feature is disabled or Advanced Security is not enabled for the repository | the feature is off for that repository: no alerts to report | complete |
| 403 "Resource not accessible by integration" | the App was never granted the permission: the repository's alerts are **unknown** | partial, and the connector's note reads "GitHub App lacks Code scanning alerts: read" (or "Secret scanning alerts: read") with the number of repositories affected |
| any other 403 (including one that only carries an `X-Accepted-GitHub-Permissions` header, which GitHub sends broadly) or another failure | a failed read | partial, "GitHub alert reads failed on N repository reads" |

Once one repository answers that the App lacks a permission, the remaining
repositories are not asked for that alert kind: the permission belongs to the
installation, so each would be refused the same way. Grant the permission in the
App's settings and accept the new permission request on the installation; the
next sweep clears the note.

Each repository also says whether its alerts were read: `code_scanning_alerts` and
`secret_scanning_alerts` on the `github_repo` asset are `read` (a listing answered for
the repository and the feature is on for it), `not_enabled` (Advanced Security is
not licensed; GitHub answered that the feature is off for the repository; the
repository's `secret_scanning` setting is `disabled`; or, for code scanning on a
private or internal repository, its GitHub Code Security setting, `code_security`
from `security_and_analysis`, is `disabled`) or `unknown`, with
`code_scanning_alerts_reason` / `secret_scanning_alerts_reason` saying why (the
missing App permission, a failed read, an archived repository, whose
code-scanning alerts are not read, or a private or internal repository whose Code
Security setting was not read: an org listing with nothing for it says only that
nothing was scanned). Neither `not_enabled` nor `unknown` is a clean result. A
public repository needs no license to be scanned, so an answered listing reads
`read` there. A `read` is stamped with the day
it was read (`code_scanning_alerts_read_at` / `secret_scanning_alerts_read_at`). A
sweep a rate limit cut, or that never reached a repository, keeps the stored
answer and its day, so the coverage changes only when the repository's standing
does; a kept `read` expires to `unknown` ("last read <day>, not re-read since")
once more than 72 hours have passed since the start of that day, or at once when that day lies ahead of the clock. A read that
failed or panicked is `unknown` at once. None of these keys is written to the
change log. The repository's `secret_scanning:
enabled` setting says what GitHub scans; it does not mean Vulngraph read the
alerts, and a repository whose alerts are `unknown` is not clean.

### A large installation

An installation of more than 50 repositories is synced as several jobs
([ADR 117](../adr/117-per-scope-sync.md)): one for what is installation-wide
(the App inventory, organization posture and image commits) and one per batch
of 50 repositories, the least recently read first, six at a time across every
sync worker. Each batch has its own time budget, so an installation that one
sync could not finish is read in full in one run. The installation's listings
(repositories, workflows, App installations, organizations, personal access
tokens) retire what they no longer return only when every batch was read in
full; a batch that failed or ran out of time leaves its repositories unread
and the sync partial. The batches share the installation token's rate budget,
so they keep together to the pace one sync keeps alone, and a secondary rate
limit any of them meets holds them all back. Each batch's SBOM reads have the
per-sweep allowance below.

### SBOM reads and the rate budget

Each repository's SBOM costs a generate request plus up to six polls against the
installation's hourly REST budget, shared with every other read of the sweep.
The SBOM reads run beside the repository source scan, the repositories attempted
longest ago first (never-attempted first), at most 400 a sweep; a repository
whose tree is unchanged is served from its stored SBOM and costs nothing. A read
starts only while the sweep has time to finish it and the installation's REST
budget, as GitHub last reported it, stays above a fifth of the hourly window (at
least 500 requests), which the source scan needs; the first 25 reads of each pass
need only 100 requests left, so a source scan that spends the window down to its
floor cannot leave a sweep with no SBOM read. A repository whose tree the sweep
learns only from its source scan has its SBOM read after the scan, and the scan
stops early enough to leave those reads their own share of the sweep (a fifth of
the time left, from 4 to 6 minutes); a scan cut there continues with the rest
next sweep, as a scan cut by the time budget does. The rest wait for a later
sweep, a repository without the dependency graph (404) is asked again after 12
hours, and any other failed read after one hour. When GitHub rate limits a read,
the sweep stops asking. The connector's note counts the outcomes ("SBOM read for
800 of 950 repositories; 150 deferred to later sweeps ..."), and a repository
whose SBOM was not read reports `sbom_coverage: unknown`, so a missing dependency
is never read as an absent one. A repository whose dependency graph is off reports
`sbom_coverage: not_enabled` instead: nothing later will read it, so it does not
keep the sweep partial, but it is counted apart (`repositories_without_sbom` in a
finding's repository lineage, omitted when the coverage could not be read) and never
read as clean. A repository that has not been seen for 48 hours counts as unread
whatever its last sweep recorded, because its `depends_on` edges have aged out, so a
connector that stopped syncing reads `repo_read: unknown`, not `complete`. The
coverage report counts repositories with a complete SBOM read beside those with a
`depends_on` edge.

### Optional organization permissions: settings, secrets and fine-grained tokens

Three more optional **organization** permissions let the collector judge the
organization itself. All are read-only, and an organization owner must approve
each one. The collector reads them only for an organization that owns a listed
repository, only when the installation token reports the permission at `read` or
`write` (a token without it is not asked, so there is no failed request), and
bounds every list.

| Permission (organization) | Calls (`internal/collect/github`) | Backs |
|---|---|---|
| Administration: read | `GET /orgs/{org}`, `GET /orgs/{org}/actions/permissions`, `GET /orgs/{org}/actions/permissions/workflow` (`orgposture.go`) | the `github_org` asset's `two_factor_required`, `default_repo_permission`, `members_can_create_public_repos`, `members_can_fork_private_repos`, `actions_enabled_repositories`, `allowed_actions`, `sha_pinning_required`, `default_workflow_permissions` and `can_approve_prs`, and the checks `github-org-2fa-not-required`, `github-org-default-permission-write`, `github-org-actions-allow-all`, `github-org-default-token-write`, `github-org-actions-can-approve-prs`. Also the installation list above |
| Secrets: read | `GET /orgs/{org}/actions/secrets` (at most 10 pages of 100; names, visibility and timestamps, never values) (`orgposture.go`) | `secrets_count`, `secrets_broad_visibility`, `secrets_stale` and the names behind them, and the checks `github-org-secret-broad-visibility` (visible to all repositories) and `github-org-secret-stale` (not updated in 365 days) |
| Personal access tokens: read | `GET /orgs/{org}/personal-access-tokens` (at most 10 pages of 100) and, for at most 100 tokens limited to chosen repositories, `GET /orgs/{org}/personal-access-tokens/{pat_id}/repositories` (at most 3 pages of 100, 4 at a time) (`pat_inventory.go`) | one `github_pat` asset per fine-grained token (owner, repository selection, flattened permissions, expiry and last use) with an edge to each listed repository it is limited to, and the checks `github-pat-no-expiry`, `github-pat-all-repos`, `github-pat-admin-scope` and `github-pat-stale` |

Per organization this is 3 requests for the settings read, up to 10 for secrets,
up to 10 for the token list and up to 300 for token repository scopes (100 tokens,
3 pages each): 5 when the organization has no secret past the first page and no
token, 323 at most. It does not grow with the number of repositories.

A key is written only for a value GitHub returned. GitHub reports some of these
fields to organization owners only (`two_factor_requirement_enabled` is
`boolean or null`), and whether an installation token receives them, and whether
it can list the tokens at all, has not been verified against a live installation.
Whatever the token cannot read is left out: the organization asset says which
permission is missing (`missing_permissions`) and which read failed (`unread`),
no check fires on it, and a finding already open on it is not closed as fixed.
Only fine-grained tokens an owner has approved for the organization are listed;
classic personal access tokens cannot be listed and are not covered. The listing
does not say which tokens belong to people who have left the organization.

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
