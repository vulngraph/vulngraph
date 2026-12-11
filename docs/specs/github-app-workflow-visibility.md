# GitHub App and workflow visibility

**Status:** implementation
**Date:** 2026-11-27
**Issue:** https://github.com/vulngraph/vulngraph/issues/18

## Problem and goals

Repository inventory alone cannot distinguish an App from an installation or a
narrowed workflow token. Add observed grants and static workflow declarations,
with explicit unknown coverage, lifecycle handling, and potential-path findings.
A shared App or secret reference alone is never evidence of compromise.

## Design

Use the configured App JWT for its identity and installation metadata, and the
existing installation token for organization installation enumeration. Do not
exchange credentials for other installations. Inventory other Apps' identity
only where the authorized API exposes it. App distribution visibility remains
unknown: repository visibility does not establish App visibility.

Project identities, installations, workflows and requested token scopes as
separate assets. Store source snapshots and coverage in asset metadata, using
the existing versioned ClickHouse asset/edge storage. Preserve prior observed
source data on denied, malformed, failed or truncated reads and mark it unknown;
replace snapshots only with complete reads. This reuses the existing storage
contract rather than creating a second inventory store. Any storage migration
must address a demonstrated schema requirement, not duplicate these records.

Graph relationships are bounded by installations, memberships, workflows and
explicit token targets. Broad tokens connect to their installation, not every
pair of repositories sharing an App. Restricted scopes connect only to their
observed targets. Graph reach does not treat static declarations as confirmed
execution. Findings describe potential paths and their conditions, with no raw
secrets or credentials retained. Credential references are scoped to the source
workflow; their names do not identify a shared key.

Parse the official App-token action, literal identities, scope/permissions,
reusable workflow declarations, conditions, and public-input execution signals.
Unresolved expressions remain unknown. Preserve AWS/GCP declaration correlations
and assess Azure login client/tenant identities against collected inventory.
Execution evidence is out of scope: no Actions run logs or secret values are read.

## API capability evidence

Verified against official sources on 2026-11-27:

- [Apps API](https://docs.github.com/en/rest/apps/apps): JWT-only App identity and
  installation metadata; installation tokens cannot replace the JWT. Token
  creation can narrow repositories and permissions, never widen installation grants.
- [Organization installations](https://docs.github.com/en/rest/orgs/orgs#list-app-installations-for-an-organization):
  installation-token support requires organization Administration read permission.
- [Installation repositories](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation):
  describes the authenticated installation's accessible repositories. It is not
  a directory of another App's selected repositories.
- [App visibility](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private):
  public/private controls who may install an App, not repository visibility.
- [Official token action](https://github.com/actions/create-github-app-token):
  defaults to the current repository; owner alone requests the owner's full
  installation; explicit repositories narrow access; permission inputs narrow
  grants. Both legacy app-id and current client-id inputs exist.
- [Workflow events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_target):
  pull_request_target can expose privileged workflow context to untrusted inputs;
  the trigger alone does not demonstrate execution of attacker-controlled code.

## Validation and rollout

Test dangerous/safe workflows, unknown expressions, separate installations,
read-only/narrow permissions, membership gaps, API failure/truncation and lifecycle
changes. Correct the scale fixture to use New(), populated workflow trees and
relationship assertions. Measure 100/1,000/10,000 repositories under the shared
hardware lock, recording requests, elapsed time, memory and graph cardinality.
Regenerate the graph contract and bump the snapshot schema when changing DDL.

## Implemented boundaries

The Graph query library and named query API include App-grant, token-scope,
workflow/cloud and deployment investigations. A separate Cypher evidence table
shows unknown coverage and unresolved targets without presenting them as clean.
The [query cookbook](../queries.md#github-apps-and-workflows) lists the finding IDs
and prerequisites. The [Acme demo](../demo.md) supplies explicitly synthetic
sample findings and graph observations; it does not run workflow detection
against a real repository or invent Action CVEs.

The connector reads default-branch workflow files (50 per repository, 1 MiB per
file), recognizes the official `actions/create-github-app-token` action, and
records other credential references and reusable-workflow call sites. It does
not evaluate arbitrary expressions, execute code, follow reusable workflow refs,
or infer credentials shared by equal secret names. Custom App-token scripts and
third-party token actions are outside static token-scope resolution. File-read
coverage is separate from these analysis limits. Literal App/client IDs identify
declarations; they do not prove the private key belongs to that App.

Repository pagination defaults to 50 pages (5,000 repositories). The 10,000-repo
fixture explicitly raises the limit to 101 pages. A capped enumeration is partial
and cannot establish removal. Production deployments must budget GitHub requests
and rate limits independently of the synthetic fixture timings below.

AWS/GCP cloud target declarations continue to join live inventory, now also from
the workflow node. Edges retain declaration/unknown/execution conditions through
The graph engine loading. Azure login client/tenant IDs are inventoried, but the existing
Azure connector supplies principal object IDs and role grants without the client
ID/tenant mapping or federated credentials. Azure workflow identity resolution is
explicitly unknown; no object-ID/client-ID guess or trust confirmation is made.

App assets record the owner login, `owner_type` (`user`, `organization`,
`enterprise`), the App's declared `permissions` and `events`, `created_at`,
`updated_at` and `external_url`. An enterprise owner is an Enterprise object with
a slug and no login: its slug is stored as `owner_enterprise` and `owner` stays
empty. Installation and grant assets record `target_type`, `account_type`,
`events`, `created_at`, `updated_at`, `suspended_at` and `suspended_by` when
suspended, and `single_file_paths` when returned. A field the API did not return
is stored as `unknown`; the installation listing stays complete without these
fields, since older GitHub Enterprise Server versions omit some. No enterprise
endpoint is called: enterprise installations and Apps the organization listing
does not return are not inventoried.

Two values are derived on each installation and grant. `app_relationship` is
`own` (the connector's own App), `enterprise_owned` (the owner is an enterprise),
`first_party` (the owner is the organization or user the App is installed on),
`third_party` (any other known owner) or `unknown` (the owner was not read, for
example a failed `GET /apps/{slug}`, or the connector's own App could not be
established). `permissions_current` is `true` when the installation's granted
permissions equal the App's declared permissions, `false` when they differ, and
`unknown` when the declared permissions were not read. An account that has not
accepted a permission update keeps its old grant, so `false` is the only
observable sign of a pending or declined update; it does not say which.

Installations and grants are separate: grant and token-scope generations change
when observed permissions, events, repository selection, single-file paths,
target, memberships or suspension changes. `updated_at` alone does not start a
new generation. Complete source
scopes use the existing bounded retirement/confirmation pipeline. Failed reads
retain prior sanitized snapshots with unknown coverage. Large retirement sets
remain subject to the existing confirmation window and bounded drain; old
potential topology can remain during that window. A suspended or removed
connector installation that can no longer mint its observer token fails the sync
and retains previous inventory; it does not assert deletion from failed auth.

No Postgres or ClickHouse columns/tables are added: versioned assets, JSON metadata,
edge properties and the existing Goose retirement migrations provide the required
storage. The graph engine DDL and snapshot schema are bumped and the generated graph
contract is regenerated. Storage integration tests exercise round trips, unknown
observations, grant retirement and replay on a fresh migrated database.

The reproducible collector benchmark is
`scripts/benchmark-github-visibility.sh NEW_OUTPUT_DIRECTORY`. It compiles outside
measurement and runs three repetitions for each 100/1,000/10,000 fixture, with
normal and denied-GraphQL variants. Fixtures contain a broad App token, a current
repository token with read permission, a public-input execution path and a cloud
identity declaration per repository, with one App installation in one organization.
Half the repositories are public. Many-installation scaling is not measured. Repeats
include prior snapshots. Exact assets/edges and relationship-family counts,
linear API requests and total allocation bounds are test assertions. OS maximum
RSS is recorded separately from Go total allocations. These are deterministic
local transport measurements, not GitHub quota/latency capacity claims.

Narrowing a minted token does not narrow its App private key. A separate potential
key-exposure finding therefore covers an untrusted execution path in the very job
that declares the private-key input, even if the token is restricted to the source
repository. Trusted minting in a separate job is distinguished from that pattern;
no shared credential is inferred across jobs or workflows by secret name.

## Path finding rules

The three path findings (`github-app-key-untrusted-job`,
`github-app-public-input-private-access`,
`github-workflow-public-input-cloud-{aws,gcp,azure}`) are derived from one
workflow file at a time. Each needs all of the following.

**A privileged trigger an outsider can cause.** `pull_request_target`,
`issue_comment`, `issues`, `discussion`, `discussion_comment` and `workflow_run`
run from the default branch with secrets and a write-capable token, and someone
without write access can cause them. `pull_request`, `pull_request_review` and
`pull_request_review_comment` run a fork's pull request with no secrets and a
read-only token, and a same-repository pull request needs write access, so they
are not public input. `repository_dispatch`, `workflow_dispatch`, `push`,
`schedule`, `merge_group`, `workflow_call` and every other event need write
access. The workflow records the privileged triggers it declares as
`public_input_triggers`.

**Untrusted execution in the job.** Either a `run:` step or a local `uses: ./`
action that follows a step which put pull-request-controlled code in the
workspace, or an attacker-controlled context interpolated into a script.

- An `actions/checkout` step is untrusted when its `ref` contains
  `github.event.pull_request.head.`, `github.head_ref`, `refs/pull/`,
  `github.event.workflow_run.head_sha` or `github.event.workflow_run.head_branch`,
  or its `repository` contains `github.event.pull_request.head.repo.` or
  `github.event.workflow_run.head_repository.`. A checkout with no `ref` is the
  base and is trusted. A `run:` step is an untrusted checkout when one command
  in it is `gh pr checkout`, a `git fetch` naming a `pull/` ref, or a
  `git checkout` of `github.event.pull_request.head.` or `github.head_ref`.
  Once a job has checked out untrusted code, a later trusted checkout does not
  clear it.
- A `${{ }}` expression is attacker-controlled when it references an issue,
  pull request or discussion title or body, a comment, review or review-comment
  body, `github.event.pull_request.head.ref`, `.head.label` or
  `.head.repo.default_branch`, `github.head_ref`, the head commit's message or
  author name or email, a message or author under `github.event.commits`, a
  `page_name` under `github.event.pages`, or the triggering workflow run's head
  branch or head commit message. It is reported in `run:` and in the `script`
  input of `actions/github-script`. The same expression in an `env:` mapping is
  the recommended safe pattern and is not reported.

**No same-repository guard on that execution.** A job or step `if:` that has
`github.event.pull_request.head.repo.full_name == github.repository` as a
conjunct (either operand order, with or without `${{ }}`, combined with other
terms by `&&`) can only be true for a pull request from the repository itself.
Steps under such a condition are skipped when looking for untrusted execution,
and the credential step's `condition` is recorded as `same_repository`.
`github.event.pull_request.head.repo.fork == false` and
`!github.event.pull_request.head.repo.fork` are accepted only when
`pull_request_target` is the only privileged trigger the workflow declares: on
any other event `github.event.pull_request` is null and the comparison is true.
A guard inside an `||` alternative, an expression that cannot be split into
`&&` terms (parentheses are followed eight levels deep), and checks of
`github.actor`, `github.triggering_actor` or author association are not guards;
the condition stays `conditional` and the finding is raised.

The guard is judged on the step that runs the untrusted code, not on the step
that declares the credential. A guard that covers only the credential step is
recorded on it and the finding is still raised, because the outsider's code
runs in the same job: any step of a job granted `id-token: write` can request
the OIDC token itself, and skipping the minting step does not isolate the
runner the untrusted step has already controlled.

**A credential the job can reach.** For the App findings, the
`actions/create-github-app-token` step. For the cloud findings, a resolved
literal target; and when the login federates through GitHub OIDC
(`aws-actions/configure-aws-credentials` with `role-to-assume` and no static
keys, `google-github-actions/auth` with `workload_identity_provider`,
`azure/login` with `client-id` and `tenant-id` and no `creds`), the job's
effective permissions must grant `id-token: write`, explicitly or through
`write-all`. Effective permissions are the job's `permissions` block when it
has one, otherwise the workflow's. The `id-token` permission is never part of
the default token permissions, so no block, `{}`, `read-all` or a block without
`id-token: write` means no OIDC token can be issued: the declaration and its
edge are still recorded with `oidc: not_granted`, and no finding is raised. A
login with static credentials does not depend on the grant and is reported as
before.

**A fully parsed file.** A finding comes from each workflow file that was read
and parsed in full, whether or not another file of the repository failed. One
unparsable or oversize file, or more than 50 files, leaves the repository's
`workflow_coverage` at `unknown` and the finding's `workflow_coverage` says so.
A workflow carried over from an earlier snapshot because its file could not be
read this time is kept as a declaration and is not reported again. Resolving a
finding and retiring workflow or token-scope assets still require a complete
read of the repository, so an incomplete read never resolves the finding it
raised, and the finding ID, which is derived from the file's parsed content, is
the same on an incomplete and a complete read.

Finding metadata states why it fired without holding step content or secret
values: `public_input_triggers`, `job`, `untrusted_step`, `untrusted_reason`
(`run_after_checkout`, `local_action_after_checkout`, `script_injection`),
`untrusted_evidence` (the checkout input or context name), `credential`,
`credential_step` and, for the App key, the secret reference names.

### Not evaluated

A path through any of these is neither reported nor ruled out:

- environment protection rules, required reviewers and environment secrets;
- organisation and repository settings that require approval before a fork's
  pull request runs workflows, and the default `GITHUB_TOKEN` permission
  setting;
- reusable workflows: the call site and its `secrets` mode are recorded, the
  called workflow is not followed, and a caller's permissions are not applied
  to it;
- third-party actions that check out or execute pull-request code;
- a fetch of pull-request code and its execution inside the same `run:` step,
  head refs handed to `git` through `env:`, and contexts written with index
  syntax (`github.event['comment']['body']`);
- workflow files on non-default branches;
- ordinary secrets, `GITHUB_TOKEN` write permissions, `secrets: inherit` and
  static cloud keys as credentials in their own right.

## Measured fixture evidence

Final collector replay on macOS ARM64, Go 1.26.11, GOMAXPROCS=4, with exclusive hardware
access. Each collector row is the median of three complete repetitions; allocations
are the maximum total allocated bytes per repetition, not retained heap. OS RSS
includes both normal/denied scenarios, retained results, and JSON fixture writing.

| Repositories | Requests per repetition | Collector median | Max total allocation | Process peak RSS | Assets / edges |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 313 | 11.98 ms | 16.53 MB | 32.49 MB | 605 / 702 |
| 1,000 | 3,049 | 91.45 ms | 162.57 MB | 109.10 MB | 6,005 / 7,002 |
| 10,000 | 30,409 | 826.63 ms | 1,660.12 MB | 1,247.48 MB | 60,005 / 70,002 |

Before bounded within-repository reuse, requests were 813 / 8,049 / 80,409 for
the same fixture sizes and relationships. The 10k baseline median was 907.68 ms,
maximum total allocation 1,934.37 MB and process peak RSS 1,174.57 MB. The revised
collector reduces requests and total allocation in this fixture; its observed
peak RSS is higher. RSS comes from one process per size, including repetitions
and fixture writing; this is not an isolated cache footprint or proof of a
resident-memory improvement.

The denied-GraphQL variant preserves the same relationship counts and requests;
its median times were 10.04 / 70.02 / 684.50 ms. First and repeat collections have
the same request counts; repeat collections additionally read prior snapshots
through the fixture callback. These historical fixtures used the retired synchronous
SBOM response. The [asynchronous SBOM follow-up](github-async-sbom-reports.md)
records the supported protocol's additional requests and current ceilings.
The historical gates enforced fewer than `4*N+200` requests after reuse (the baseline gate was `12*N+200`) and
less than `384 KiB*N+16 MiB` total allocation, plus exact relationship counts.

Independent replay reads persisted collector fixtures, runs production AWS/GCP
correlation and graph filtering, then loads the native graph with COPY. It verifies
`4*N+4` supplied nodes, `8*N+2` edges, and `2*N` cloud-correlation edges.
The native graph additionally contains eight standard sentinel nodes and one
schema-metadata node; exact typed node assertions account for these nine nodes.
At 10,000 repositories this is 40,013 resident nodes / 80,002 edges; native load
took 362.24 ms and 56.33 MB total allocations. The replay also verifies
the typed relationship counts, preventing a fast empty or missing-workflow pass.
The existing native AMD64/ARM64 pipeline runs this replay against its generated
fixtures (up to 1,000 repositories on PRs and 10,000 on full runs).

Raw repetitions, persisted fixtures, source patch/hash, environment and process
resource records are retained outside the repository in
`github-app-evidence/cache-final` (the pre-reuse baseline is retained in
`github-app-evidence/final`). Corrected native reports are in
`github-app-evidence/cache-native-final`. All six baseline/candidate fixture pairs
match semantically across assets, edges, findings, closures and completeness after
normalizing observation timestamps; raw fixture hashes and the ignored timestamp
fields are recorded in `github-app-evidence/output-parity-final.json`. Reproduce collection with the script above and replay
with `GITHUB_VISIBILITY_FIXTURES=/absolute/output go test ./internal/app/graphstore
-run '^TestGitHubVisibilityFixtureReplay$' -count=1 -v`. These measurements cover
bounded local work and exact relationships; 30,409 calls to a real GitHub server
would have substantial rate-limit and network costs absent from this transport.

### Request costs and remote limits

Before reuse, the fixture spent eight REST reads per repository: four independent
tree reads (Terraform, Kubernetes YAML, workflows and identifier harvest), three
reads of the same workflow file, and one SBOM read. The shared readers now finish
within each repository, using one successful tree read and one successful file
read for these consumers; those historical fixtures modeled one SBOM read.
The supported asynchronous SBOM flow now needs generation, fetch and download,
plus any pending polls; see the follow-up above for current request measurements.
Pagination, batched
branch-protection/CODEOWNERS GraphQL requests and App/GHAS enumeration add requests.

Reuse is in memory for one repository in one sync. Exact URL (base, repository,
ref, path and options) plus authorization partition entries. Eight admitted
repositories each retain at most 4 MiB of accounted key/payload bytes and 64
entries; map/slice overhead is separately bounded by entry count. Large entries
bypass retention. Tree values are defensively copied and file strings are
immutable. Failed/malformed reads, truncated/missing trees and invalid or oversized
file contents are not cached; a later reader can recover. Cancellation applies
to cache hits too. Cached raw content is released after the repository finishes,
and never persisted or shared between syncs. Tests cover these boundaries and
assert that the real source readers share reads and release retained content.

There is no ETag/Last-Modified conditional fetch or webhook-driven workflow cache.
Retained sanitized source snapshots preserve unknown observations on failure;
they do not skip fresh reads on the next sync. Repeat request counts therefore
remain the same as the first collection after within-sync reuse.

GitHub documents installation-token REST budgets of at least 5,000 requests/hour,
scaling to 12,500 outside Enterprise Cloud; Enterprise Cloud organization
installations receive 15,000/hour. User/PAT budgets and Actions `GITHUB_TOKEN`
budgets are different. GraphQL has a separate primary budget. Secondary limits
also apply, including concurrency and per-minute point limits.
[Official rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api).

The existing client tracks remaining/reset headers per bearer token, waits below
100 remaining when the context permits, and returns an error when reset exceeds
the job deadline. It attempts at most three requests for 429 responses (using
numeric Retry-After or a 60-second fallback); 5xx responses get two short-backoff
retries. A 403 is returned as an error, with primary exhaustion distinguished by
remaining=0; secondary-limit 403 does not currently receive the 429 retry path.
Unknown workflow/App coverage survives these failures. The new workflow reader
limits concurrency to eight, which alone is not a rate-limit pacing guarantee.

GitHub recommends respecting Retry-After/reset, backing off secondary-limit
errors, and authenticated conditional requests; unchanged 304 responses can avoid
primary quota consumption.
[Official API practices](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api).
Remote throughput, quota recovery and inventory freshness at 10,000 repositories
remain unmeasured. The linear request ceiling is a regression guard, not a claim
that a complete live sync fits a single quota window or the current job deadline.

## Validation completed

Pinned Go 1.26.11 and golangci-lint 2.12.2 root/nested-module checks pass,
including 110 root unit packages, nested the graph engine tests, integration-tag vet on
changed packages and targeted race tests for repository read reuse. Fresh isolated
Postgres/ClickHouse migrations and the complete integration suite pass, including
snapshot/unknown-edge persistence and idempotent grant retirement. Bun 1.4.5 lint,
338 frontend tests and the production build pass. Generated graph contracts and
schema pins are checked by the suite. Native Linux AMD64/ARM64 PR checks provide
separate architecture validation; local timings above are macOS ARM64 only.
