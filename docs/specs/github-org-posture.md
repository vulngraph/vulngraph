# GitHub posture: protection, workflows, repo settings, org and credentials

**Status:** draft (stages 1 to 3 implemented)
**Author:** Flipmonster
**Date:** 2026-12-18
**Issue:** https://github.com/vulngraph/vulngraph/issues/227

## Problem

The GitHub connector collects a lot and raises few hygiene findings from it. Only three registered
checks have Provider GitHub: `github-public-repo` (Low), `github-no-branch-protection` (Medium) and
`github-no-codeowners-file` (Medium). One compliance mapping exists (`CIS-GH-1.1`).

Four distinct gaps, checked against `main` at 7916336e (all cited files unchanged since):

1. **Collected but never judged.** ADR 107 review-requirement metadata (`review_required`,
   `review_admin_enforced`, `review_dismisses_stale`, `review_bypass_actors`, ...) is consumed only
   by codefix, not by any check. App inventory (`github_app_installation`, `github_app_grant`:
   `permissions`, `repository_selection`, `app_relationship`, `suspended`) feeds the graph only; no
   check says "third-party App with write on all repositories".
2. **A known false positive.** `github-no-branch-protection` fires on `branch_protection ==
   "disabled"`, which means classic `branchProtectionRule == null`. `branchprotection.go` says
   rulesets are deliberately not consulted, and `docs/threat-model.md:158` says bypass actors are not read (which ADR 107 made stale). The collector discards the whole
   branch-protection map when 50 or more repos are read and none has classic protection
   (`bpUniformNullFloor`), so a large ruleset-only org is already safe. The false positive remains
   for smaller orgs and for mixed estates where some repos still have classic rules: each
   ruleset-only repo there gets a Medium finding.
3. **Not collected.** Org settings (2FA enforcement, base permission, Actions policy, default
   `GITHUB_TOKEN` rights), fine-grained PATs, deploy keys, org Actions secrets, per-repo secret
   scanning, push protection and Dependabot enablement. `ghas.go` reads open and closed alerts only,
   so "secret scanning is not enabled" cannot be detected.
4. **Workflows are only half-read.** We fetch every workflow, but only to raise three credential
   path findings (`github-app-key-untrusted-job`, `github-app-public-input-private-access`,
   `github-workflow-public-input-cloud-*`). Unpinned actions, missing `permissions:`, `write-all`,
   and `pull_request_target` or script injection without a credential in reach raise nothing.

## Goals

1. Fix gap 2 first: `github-no-branch-protection` fires only when classic protection is absent
   **and** no active ruleset binds the default branch **and** the rules were observed.
   `branch_protection` itself keeps its classic-only meaning. No finding on unobserved.
2. Ship checks over metadata we already collect (gap 1). No new API calls.
3. Lint workflows from the files we already fetch (gap 4). No new API calls.
4. Collect repo settings, then org settings, then credentials (gap 3), each stage optional-permission
   and degrading to "unknown".
5. Every new key follows the existing rule: written only when observed. A denied, failed, null or
   truncated read omits the key and is reported as coverage, never as "disabled" or "0".

## Non-goals

- **Writes of any kind.** The App stays read-only (ADR 107). No remediation, no write permission,
  no separate opt-in App in this spec.
- **Classic PATs.** GitHub has no REST list of them. Leak detection (`github-pat` regex, GHAS
  secret alerts) remains the only cover. SSO-authorised credentials (Enterprise Cloud) are a
  follow-up.
- Enterprise-level settings and audit-log streaming.
- Mapping PAT owners to Okta or Google identities.
- Okta and Google Workspace posture. Separate spec; the earlier Okta and Google gap counts came from
  an older repository and were not re-verified.
- New storage tables. Reuse versioned assets and JSON metadata, as the App and workflow visibility
  spec does. (New asset and edge *types* are still registered in `internal/graphschema`.)

## Design

### 1. Rulesets and `github-no-branch-protection`

`reviewrequirement.go` already reads `defaultBranchRef.rules(first: 20)` in the same 100-repo
GraphQL batch as branch protection, but keeps only `PULL_REQUEST` rules. Extend the same read to
record, per repo, which rule **types** are active on the default branch (GraphQL enum names:
`NON_FAST_FORWARD`, `DELETION`, `REQUIRED_STATUS_CHECKS`, `REQUIRED_SIGNATURES`, `PULL_REQUEST`),
plus `ruleset_bypass_actors` (count). Only rules whose ruleset enforcement is `ACTIVE` count;
evaluate-only and disabled rulesets are ignored (the existing code returns them and filters in
`binding()`, so the same filter is required here). The rules query runs only for repos where
classic branch protection was observed, so rules are unobserved wherever
`branch_protection` is absent, including the uniform-null case. That is intended. New metadata `ruleset_coverage` is `observed` or omitted, never written as `unknown`
(a written `unknown` would let a check close its finding as fixed). It is omitted when the rules list is truncated at 20 with no deciding rule, or the query was not
permitted.

`github-no-branch-protection` becomes: classic `disabled` **and** `ruleset_coverage == "observed"`
**and** no active rule on the default branch. A repo whose rules are unobserved does not fire (today
it does; this is deliberate, unknown is not clean and not a finding). `branch_protection` keeps its
current classic-only meaning so nothing else that reads it changes.

An active ruleset with bypass actors counts as **protected** for this check ("protected, but
bypassable"). ADR 107 calls it non-binding for the *review* gate, which gives `review_required ==
"false"` for that repo. To keep the two from contradicting each other,
`github-repo-no-required-review` does not fire when an active `PULL_REQUEST` rule with approvals >= 1 has bypass actors; those repos
are reported by `github-repo-ruleset-bypass-actors` instead.

### 2. Checks over existing metadata

Each stage 1 check reads one derived key the collector writes (`branchposture.go`, `appposture.go`):
`review_missing`, `review_admins_exempt`, `review_stale_kept`, `force_push_allowed`,
`status_checks_missing`, `ruleset_bypass_present` on `github_repo`, and `third_party_high_risk_write`,
`third_party_all_repos_write`, `third_party_suspended` on `github_app_installation`. A key is `"true"` for the
gap and `"false"` for its absence, and is omitted when the reads do not settle the question (a cut-short rule
list that shows no deciding rule, an unclassified rule, an unknown review state, an installation row kept from
an earlier sweep). The judgement is made once in the collector, so a check is a plain read and an omitted key
is unknown: it neither fires nor lets a finding close. The raw review keys below remain the inputs.

Repo (`github_repo`, from ADR 107 keys and the new rule keys), each firing on its derived key being `"true"`
on a repo that is not archived: `github-repo-no-required-review` (Medium; `review_missing`),
`github-repo-admins-bypass-review` (Low; `review_admins_exempt`), `github-repo-stale-reviews-not-dismissed`
(Low; `review_stale_kept`), `github-repo-force-push-allowed` (Medium; `force_push_allowed`),
`github-repo-ruleset-bypass-actors` (Low; `ruleset_bypass_present`), `github-repo-no-required-status-checks`
(Low; `status_checks_missing`). An unknown never fires. `review_admins_exempt` is `"true"` only for a review
that comes from a classic rule alone, whose administrator enforcement is off.

Key conventions differ and both are kept. `review_required` is written as the string `"unknown"` when
the state could not be read; `review_dismisses_stale`, `review_bypass_actors` and the other review keys
are omitted in that case, and `review_admin_enforced` and `review_bypass_actors` can still be
`"unknown"` while the state is known (`asset/review.go`). The new keys are omitted when unobserved,
like `branch_protection`. Checks treat omitted and `"unknown"` alike as non-firing. Checks that read a
secondary review key (`github-repo-stale-reviews-not-dismissed`, `github-repo-admins-bypass-review`)
also require `review_required == "true"`, so they never fire on a repo with no required review.

App (`github_app_installation` / `github_app_grant`): `github-app-third-party-admin-permission`
(High; `app_relationship == "third_party"` holding administration, workflows, secrets or contents
write), `github-app-all-repos-write` (Medium; `repository_selection == "all"` with any write),
`github-app-suspended-installed` (Info). First-party and own Apps are excluded by
`app_relationship`; severities are proposals.

### 3. Workflow lint, zero new requests

`workflow_visibility.go` already fetches up to 50 workflow files per repo (the tree through
`repository_read_cache`, file contents through `fetchFileContent`) and calls
`iac.ParseWorkflowSupplyChain`, so lint adds no requests and leaves the current request ceiling unchanged (`6N+200`, `7N+200` with a pending poll before stage 3, which raises them to `7N+200` and `8N+200`; the older `4N+200` figure was retired with the synchronous SBOM endpoint, see `github-async-sbom-reports.md`).
The parser today keeps triggers, public-input triggers, tokens, calls, cloud and credential
references and the untrusted checkout and expression detection (`workflow_untrusted.go`). It does
**not** keep per-step `uses` pinning, whether a `permissions:` block exists, or `runs-on`
(`supplyJob` has no such field), so those are new parser fields. `pull_request_target` with a PR
head checkout and `${{ github.event.* }}` in `run:` reuse the existing untrusted logic.
Classes: unpinned third-party `uses:` (not a 40-hex SHA), no `permissions:` block,
`permissions: write-all`, `pull_request_target` with PR head checkout, expression injection into
`run:`, `workflow_run` consuming fork artifacts, self-hosted runner in a public repo (needs repo
visibility joined in). One check per class on `AssetType: "github_workflow"`.

`actions/` and `github/` owners are deliberately exempt from the pin rule: "third-party" means
outside GitHub's own organizations.

#### App workload federation (GitHub changelog, 2026-12-18, public preview)

A GitHub App can now trust an Actions workflow as its credential: the run's OIDC token is exchanged
for an installation token, with no private key in Actions secrets. A policy pins one repository, one
workflow file, one branch, the allowed event types, an audience and optional claims (up to 10 per App). Preview scope is private
Apps installed on their own organization. GitHub names no API to read the policies.

This turns a trusted workflow file into an identity: code that runs in it, or a change to it, acts
as the App. It affects this spec in three ways, none needing a new request:

- **Detect the federated token step on the existing token path.** `iac.ParseWorkflowSupplyChain`
  already parses `actions/create-github-app-token` into a `WorkflowToken` (`ClientID`, owner,
  permissions, public-input and untrusted-execution flags), and `workflow_visibility.go` already
  declares the `github_workflow` to `github_workflow_token` edge. Today `CredentialProvided` is true
  only when `private-key` is set. Only `github-app-key-untrusted-job` requires it;
  `github-app-public-input-private-access` does not (it fires on `exposed && privateCount > 0 &&
  repositoryContentAccess`), so a federated step (action v3.5.0 or later, `client-id`, no
  `private-key`, `id-token: write` on the job) already reaches it. The work is a `Federated` flag on
  that token, like `WorkflowCloud.Federated`, and labelling the existing finding for it
  (`credential=github_app_oidc_exchange`, `federated=true`). A key-less step without
  `id-token: write` cannot mint a token yet still fires that finding today; that existing false
  positive is out of scope here. No new asset type or edge is needed; if one is wanted, justify
  it against `GitHubWorkflowToken` and `GitHubTokenGrant`. The flag is computed beside the parsed
  struct and kept out of the workflow ID digest, like lint, or every workflow ID changes.
- **Raise the lint severity when the workflow is federated.** The lint classes above (unpinned
  `uses:`, `pull_request_target` checkout, expression injection, `workflow_run` artifacts) become
  App-token exposure there, mirroring `github-workflow-public-input-cloud-*`. Severity is a proposal
  until tuned (open question 1).
- **The trusted branch and workflow file need review enforcement.** Stage 1's ruleset-aware
  protection and required-review checks apply with extra weight to the branch and file a policy
  names; CODEOWNERS or a ruleset on `.github/workflows` is the control. A workflow that still passes
  a `private-key` secret for an organization-owned private App (`app_relationship` from the App
  inventory) is a low-severity migration hint; third-party and public Apps cannot migrate.

**Deferred (Stage 2 does not implement these two items).** The private-key migration hint needs
the App-inventory join (`app_relationship` of the App a `private-key` step uses), and the trusted
branch and workflow-file review weighting needs Stage 1's ruleset and required-review data. Both will
follow once that data is available.

Known lint gaps, also not covered in Stage 2: injection through `toJSON(github.event[...])`, and
`workflow_run` artifact downloads through `gh api .../actions/artifacts/<id>/zip` or a `curl` of
`artifacts_url`. Runners are classified against the exact standard GitHub-hosted labels; larger
runners, groups, expressions and custom labels are unknown, never hosted.

The policies themselves (too broad, risky event types such as `pull_request`, a deleted workflow)
cannot be judged from workflow files and are not collectable until GitHub exposes a read API;
tracked in open question 7. Third-party Apps are out of preview scope, so this concerns the
organization's own Apps only.

Two consequences the implementation must handle:

- **Asset IDs must not change.** The workflow asset ID is derived from a digest of the parsed
  workflow JSON (`workflow_visibility.go:190-191`), and token and reference assets key off it. Adding
  a lint field to that struct would change every ID on the first sweep, retiring and recreating every
  workflow asset. Lint is therefore computed beside the parsed struct and kept out of the ID digest.
- **Carried-over snapshots have no lint.** A snapshot kept from an incomplete scan predates lint and
  is marked `lint_coverage=unknown`, never an empty (clean) set.

`derivationVersion` (`repository_derivation.go`) is bumped, because the stored derivation changes.

The three existing path findings are untouched. Lint findings are hygiene, not attack paths.

### 4. Repo settings

`allow_forking` is in the `/installation/repositories` payload we already page (a new struct
field, no new request). `hasVulnerabilityAlertsEnabled` and `isSecurityPolicyEnabled` are GraphQL
fields on the existing 100-repo batch. `deployKeys` is a connection, so it needs `first: N` and
`pageInfo`, and nested connections raise GraphQL node cost: the batch is no longer exactly 1 point
per 100 repos, and the real cost is measured in the PR and recorded in the performance inventory.
`security_and_analysis` is **not** in the installation repositories payload; it comes from
`GET /repos/{owner}/{repo}`, which is one request per repo and needs admin. It is the one repo
setting that adds N requests, so it ships as its own sub-step with bounded concurrency (8, as SBOM
and GHAS), a published ceiling, and the option to leave it off. Absent or null is **unobserved**,
never "disabled".
New keys: `secret_scanning`, `secret_scanning_push_protection`, `dependabot_alerts`,
`has_security_policy`, `deploy_keys_write` (count, only when fully paginated), `allow_forking`.
Checks: `github-repo-no-secret-scanning`, `github-repo-no-push-protection`,
`github-repo-no-dependabot-alerts`, `github-repo-write-deploy-key`, `github-repo-no-security-policy`.
Permissions: Administration: read, already requested.

**Stage 3 as built.** Keys are written per setting and only when read: `secret_scanning`,
`secret_scanning_push_protection` and `dependabot_alerts` are `enabled` or `disabled`,
`has_security_policy` is `true` or `false`, `deploy_keys_write` is a count and `allow_forking` is
`true` or `false`. A check reads one key and fires on the gap. `deployKeys` is read with `first: 10`: a
repo with more, a key whose access was not returned or a refused connection writes no count (a write key
seen on a cut-short list is not counted either). The GraphQL read is one query per 100 repositories asking
for 1,000 nodes (100 repos x 10 keys): about 1 point by GitHub's documented formula (requests per
connection divided by 100, minimum 1; the `repository` lookups are not connections), a static
estimate to confirm with `rateLimit { cost }`. The settings fields are a separate query from the
branch batch, so they add N/100 GraphQL requests. `security_and_analysis` is read with `GET /repos/{owner}/{repo}`, 8 at
a time, for non-archived repos only; the connector configuration `repo_security_settings: off` skips it.
Nothing in this stage is asked without Administration: read. Request ceiling: `7N+200`, `8N+200` with
a pending SBOM poll (measured fixture at N=1,000, all requests including SBOM downloads: 5,059 before and 6,069 after,
a rise of 1,010 = N REST requests + N/100 GraphQL batches; denied GraphQL 5,049 to 6,059, pending
6,059 to 7,069). The N REST requests run before the CODEOWNERS, workflow and SBOM reads.
Public repos are not excluded from the secret scanning check (open question 5 is unresolved), and
private repos without a Secret Protection or GHAS licence may report secret scanning disabled, so
the check will be noisy there. Archived
repos are not read, so their keys are absent and the checks do not fire. `allow_forking` has no check.
Severities: secret scanning medium, push protection low, Dependabot alerts low, write deploy key medium,
security policy info (proposals).

### 5. Org settings and credentials (optional permissions)

Already optional and documented: org Administration: read (`installations`, and the org Actions
permission endpoints). Genuinely new: org Secrets: read and org Personal access tokens: read.

New `github_org` asset (ID `github:<base_url>:org:<login>`, built with `visibilityID` like the other visibility assets so a GHES connector and github.com never share a row), one per org the installation covers, with the
observed-only keys: `two_factor_required`, `default_repo_permission`,
`members_can_create_public_repos`, Actions `allowed_actions`, `sha_pinning_required`,
`default_workflow_permissions`, `can_approve_prs`, org-secret `visibility` and `updated_at` ages
(names and timestamps only, never values), and `missing_permissions`. New `github_pat` asset for
fine-grained PATs (`GET /orgs/{org}/personal-access-tokens`, documented as App-only): owner,
`repository_selection` (`all`, `subset` or `none`), flattened permissions, `token_expires_at`, `token_last_used_at`, with edges
to repos in scope. Checks: `github-org-2fa-not-required`, `github-org-default-permission-write`,
`github-org-actions-allow-all`, `github-org-default-token-write`, `github-org-actions-can-approve-prs`,
`github-org-secret-broad-visibility`, `github-org-secret-stale`, `github-pat-no-expiry`,
`github-pat-all-repos`, `github-pat-admin-scope`, `github-pat-stale`.

Whether an installation token can read the owner-gated org fields (`two_factor_requirement_enabled`
is documented as `boolean or null`) and `members?filter=2fa_disabled` (owner-only) is not documented.
Stage 0 below decides how much of this ships.

**Stage 4 as built (no live verification yet).** The stage was written and tested against fixtures only.
The stage 0 spike has not been run, so it is unknown whether an installation token receives
`two_factor_requirement_enabled`, `default_repository_permission` and the other owner-gated org fields,
and whether `GET /orgs/{org}/personal-access-tokens` accepts an installation token at all. The design
makes that safe: every key is written only when GitHub returned a known value, and whatever the token
cannot read is left out, so a check neither fires nor closes a finding on it.

- Permissions are the installation permission names `organization_administration`,
  `organization_secrets` and `organization_personal_access_tokens`, each accepted at `read` or `write`.
  A read is made only when its permission is reported; otherwise nothing is requested and the `github_org`
  asset lists it in `missing_permissions`. A read that was requested and failed, was forbidden, returned
  another organization's login or was cut short is named in `unread`.
- `github_org` (`github:<base_url>:org:<login>`, one per organization owning a listed repository) carries
  `two_factor_required`, `default_repo_permission`, `members_can_create_public_repos`,
  `members_can_fork_private_repos`, `actions_enabled_repositories`, `allowed_actions` (left out when Actions
  is disabled for every repository, because no policy then applies), `sha_pinning_required`,
  `default_workflow_permissions`, `can_approve_prs`, and, only when the secret list was read to its end,
  `secrets_count`, `secrets_broad_visibility` (visibility `all`; `private` and `selected` are not judged
  broad), `secrets_stale` (not updated in 365 days), the capped names behind both and
  `oldest_secret_updated_at`. A secret with a visibility or timestamp the collector does not understand
  leaves the matching verdict out unless a proven gap already decides it. Only Actions secrets are read;
  Dependabot and Codespaces org secrets are not.
- `github_pat` (`github:<base_url>:pat:<org>:<pat_id>`) carries owner, `repository_selection`, flattened
  `scope:name` permissions, `token_expires_at` and `token_last_used_at` (omitted when null), and the derived
  `no_expiry`, `all_repos`, `admin_scope` and `stale` (90 days; a never-used token counts from
  `access_granted_at`). An expired token has no gap, and a token whose `token_expired` was not returned has
  no derived key. Classic tokens are not listed by GitHub and stay out of scope.
- Edges: a `subset` token gets a `github_grant_repository` edge to each listed repository the installation
  also lists, with `coverage` `complete` or `observed_intersection` when its repository list hit the page
  cap. That edge type is reused, so no graph schema or loading-set changes. `repositories_coverage` is
  omitted for a token whose scope was not read.
- Checks and proposed severities (the spec had none): `github-org-2fa-not-required` High,
  `github-org-default-permission-write` Medium, `github-org-actions-allow-all` Low,
  `github-org-default-token-write` Medium, `github-org-actions-can-approve-prs` Medium,
  `github-org-secret-broad-visibility` Medium, `github-org-secret-stale` Low, `github-pat-no-expiry` Medium,
  `github-pat-all-repos` Medium, `github-pat-admin-scope` High, `github-pat-stale` Low. Each reads one key.
- Retirement: `<installation>/github:orgs` is claimed with a complete repository list;
  `<installation>/github:pats` only when, in addition, the token permission was reported and every
  organization's token list was read to its end. Both families are allow-listed in `internal/app/forget`.
- Request budget, per organization and independent of the repository count: 3 for settings, at most 10 for
  secrets, at most 10 for the token list and at most 300 for token repository scopes (100 tokens, 3 pages
  each, 4 at a time), so 5 in the scale fixture and 323 at most. The `7N+200` and `8N+200` (pending
  poll) fixture ceilings of stage 3 hold for the fixture with these 5 requests included; a real organization adds up to 323 requests on
  top of `7N+200` / `8N+200`, and the `+200` slack holds for the fixture only. The counts exclude
  rate-limit retries (up to 3 attempts per request), the same convention as stage 3.
- Organizations are discovered from the listed repositories, so an installation with no selected
  repositories yields no `github_org`, and a complete listing then retires the existing org and token
  rows. That is the safe direction: nothing stale keeps a finding open.
- `allowed_actions` is written only when `enabled_repositories` was returned and is not `none`.
- `admin_scope` is `true` when any returned scope holds a high-risk write, `false` only when both the
  organization and repository scopes were returned and neither does, and omitted otherwise. An expired
  token (`token_expired` true) gets all four derived keys `false`, whatever else is absent, because it
  cannot authenticate: an open finding on it closes, and reopens if the owner regenerates the token.
- The high-risk permission list is shared with the stage 1 App check
  `github-app-third-party-admin-permission`, which this stage widened with `organization_dependabot_secrets`
  and `organization_personal_access_tokens`; it now fires for a third-party App holding either at write.
  `organization_dependabot_secrets` as an installation permission key is unverified until the live spike.
- Retirement is gated by `forget` (shadow mode by default) and refused as `population_too_small` below
  `MinScopePopulation` (10) stored rows in a scope. `github:orgs` normally holds one row, so an org row is
  in practice not retired by deletion reconciliation; the same applies to `github:installations`. A
  token scope retires only once it holds ten or more rows. The mechanism is unchanged.
- Not built: mapping a token owner who has left the organization (open question 4), org Dependabot
  secrets, pending token requests and SSO-authorised credentials.

### Constraints carried from existing specs and ADRs

- Unknown is never clean and never carried forward (ADR 107, App and workflow visibility spec).
- Failed or truncated reads keep prior snapshots and mark unknown; retirement needs a complete
  observation. New asset types get a `MarkComplete` scope. Edges are declared in
  `internal/graphschema`, with a schema bump and `EdgeFreshnessCond` on readers.
- Each endpoint has an explicit status map. For example `vulnerability-alerts` returns 404 when
  disabled, which is an observation, not a missing permission.
- Counts are written only when every page was read.
- Request budget: stage 1 adds fields to an existing batch (a measured GraphQL cost); stage 3 adds
  GraphQL node cost and, for `security_and_analysis`, N REST requests; stage 4 adds a handful of
  org-level calls (bounded by org count, not repo count). Each PR gives its ceiling and updates the
  performance inventory (`go run ./cmd/perf-inventory -check`, PR template "Performance impact").
  New asset types follow `asset.inventoryReadCond` where the UI shows them.

### Docs and counts

`docs/iam/identity-and-code-connectors.md` is the canonical permission table and gets the optional
org permissions. `docs/connecting.md:340-343` is stale (omits Pull requests: read, and says no
organization permissions are needed although org Administration: read is optional for installation
inventory) and is corrected in stage 1. `docs/threat-model.md:158` (bypass actors) is corrected with
section 1. Coverage statements live in `docs/capabilities.md:61` and the generated
`docs/cspm-coverage*` (via `cmd/cspm-coverage`, `cmd/coverage-gen`); regenerate, do not hand-edit.

## Alternatives considered

- **OpenSSF Scorecard as the source.** Good for workflow and branch hygiene but a separate scanner
  and cadence, no tokens, apps or org settings. Revisit as an input to workflow lint.
- **One asset per setting.** Rejected: org and repo settings are plain metadata on one asset. PATs
  get their own assets because they have owners, expiry and edges.
- **Per-repo REST for repo settings.** Rejected for the request ceilings; GraphQL batches and the
  repo list payload cover most of it.
- **Firing `github-no-branch-protection` on unobserved rules, as today.** Rejected: it is the
  false-positive source.
- **One large PR.** Rejected; see Rollout.

## Testing

- Rulesets: fixtures for classic-only, ruleset-only, both, neither, bypass actors, truncated rules
  list, unreadable rules. The ruleset-only fixture must not fire `github-no-branch-protection`.
- Per key: omitted on failed, forbidden, null and partially paginated reads; per-endpoint status
  maps honoured. Behavioural collector tests, not source scans.
- Per check: table tests including the `unknown` and archived cases (must not fire).
- Workflow lint: true-positive and look-alike negatives (`pull_request_target` without checkout, a
  SHA-pinned action with a version comment, a `run:` using `${{ github.sha }}`).
- Existing path-finding tests, `reviewrequirement` tests and the request-ceiling tests stay green;
  `derivationVersion` bump covered.
- `required_keys_gen.go` and coverage render regenerated; the generator tests pass.

## Rollout

0. **Spike** on a real installation: which org fields, `installations` and `2fa_disabled` an
   installation token actually receives. Shrinks stage 4 if needed.
1. **Rulesets and checks over existing metadata** (sections 1 and 2) plus the `connecting.md` fix.
   No new permission.
2. **Workflow lint** (section 3). No new request.
3. **Repo settings** (section 4). Administration: read already requested.
4. **Org settings and PATs** (section 5). New optional permissions an org owner must approve;
   until then the keys are omitted and coverage shows the gap. Built without the stage 0 spike (see
   "Stage 4 as built"); live verification is pending.

Each stage is its own PR citing this spec, with DCO sign-off. Rollback is removing the checks;
collected keys are inert. Stage 1 changes `github-no-branch-protection` behaviour (fewer
findings on ruleset-only orgs, none on unobserved), which is called out in the PR.

## Open questions

1. Severities above are proposals; ship anything Info-only until tuned?
2. Ruleset with bypass actors: protected-but-bypassable (this spec) or not protected (ADR 107
   semantics for the review gate)?
3. What an installation token returns for owner-gated org fields (stage 0), and whether it can list
   fine-grained tokens. Stage 4 is built to leave anything unreturned out; the spike is still to run.
4. PAT owner who has left the org: needs the member list; in stage 4 or later?
5. `github-repo-no-secret-scanning`: public repos get it free; exclude them?
6. Compliance: only `CIS-GH-1.1` exists. New checks ship unmapped until each CIS GitHub id is
   confirmed against the benchmark text.
7. App workload federation policies: collect them when GitHub publishes a read API (none named in
   the 2026-12-18 changelog). Until then only the workflow-side detection above exists.
