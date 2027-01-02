# ADR 107 — Code fixes go through pull requests the agent opens; Vulngraph reads them and tracks them to done

**Status:** accepted (2026-12-15) · within ADR 087 (no autonomous remediation), alongside ADR 104

**Amendment (2027-01-02):** Standing review rules with bypass actors or unbound administrators can use
`pr_review`, with warnings; an unknown bypass list still requires `vulngraph_approval`.

## Context

The executor runs eight cloud actions, after a person approves one. A fix that belongs in code
(a Terraform resource, a manifest) had no path: the agent was left to open a pull request on its
own, and Vulngraph neither told it where the fix goes, nor knew whether a pull request existed, nor
learned whether it fixed anything.

Vulngraph's GitHub App is read-only on purpose, and its credential is the most useful thing in the
estate to steal. Giving it write access to code is a much larger grant than the eight cloud actions
carry. The agent already has what it needs to open a pull request (Claude Code with `gh`, or a bot
account), and GitHub already has an approval mechanism that people trust: required reviews.

## Decision

**Vulngraph never writes code.** It tells the agent where and how to fix, lets the agent open the
pull request with the agent's own GitHub access, and tracks the pull request to done. Its App stays
read-only.

**Observe the review rule.** The GitHub collector reads, for each repo's default branch, the classic
branch protection (`requiresApprovingReviews`, `requiredApprovingReviewCount`,
`requiresCodeOwnerReviews`, `dismissesStaleReviews`, `isAdminEnforced`) and the active repository and
organization rulesets that apply to it (`pull_request` rule: `requiredApprovingReviewCount`,
`requireCodeOwnerReview`), in the same GraphQL batch as branch protection. It stores a normalised
result on the repo asset: `review_required` (`true`, `false` or `unknown`), `review_count`,
`codeowner_review`, `review_source` (`branch_protection`, `ruleset`, `both`, `none`), and
`review_admin_enforced`, `review_dismisses_stale`, `review_requires_last_push` and `review_bypass_actors`.
An approving classic rule or pull-request rule of an **active** ruleset counts even if it has bypass
actors. An evaluate-only or disabled ruleset does not count. Anything that could not be read is `unknown`, never `false`, and an unknown
is never carried forward from an earlier sweep: a stale `true` is the one unsafe value.

**The approval gate is decided from observed facts** (`codefix.DecideGate`):

- `pr_review`: the default branch requires at least one approving review by people, AND, where the
  repo's CODEOWNERS covers the planned path (or may cover it: a file that was read but not stored),
  code-owner review is required too, AND a push after an
  approval cannot ride on it (stale approvals are dismissed, or the last push needs another person's
  approval), AND the list of actors who may bypass the review was read. Bypass actors and administrators
  not observed to be bound produce warnings; GitHub's review is the approval, so the agent may open the
  pull request at once. A zero-bypass review ruleset binds everyone even beside a bypassable classic rule;
  settings found only on bypassable rules do not establish protection for their bypass actors.
- `vulngraph_approval`: anything else. An unprotected branch, a review count of zero, a missing or
  unreadable protection or ruleset, a repo outside inventory, code-owner review not required where
  CODEOWNERS covers the path, nothing dismissing a stale approval or requiring approval of the last push,
  a bypass list that was not read, and a repo whose inventory was last seen more than the restamp
  interval plus the sync backoff ceiling plus a sync interval ago (its review rule, default branch and CODEOWNERS are then not relied on, and
  nothing is linked until a sync). The gate fails closed: a person approves the plan in the Inbox
  first, the same gate as a cloud proposal, and only then is the agent told it may open the pull
  request.

**Tools.** `plan_code_fix` (read only) returns the target repo and path with the evidence behind them
and each declared claim's `use`, the reviewers, the ground rules, the observed review requirement, the
`gate` and its reason, or abstains with a reason. Under `vulngraph_approval` the agent files a
`code_fix` proposal (`propose_code_fix`); the repo and path are taken from the plan, never from the
agent. `link_pull_request` records a pull request against the plan after Vulngraph reads it with its
own read-only App. Neither tool is open to an account-limited credential: repo assets belong to no
account, and a plan would reveal a repo (the rule `fix_location` already follows).

**A `code_fix` proposal never runs anything.** It is an `agent_proposals` row with `kind = 'code_fix'`:
no connector, no executor action, no plan hash from the executor. Approving it records the person's
yes and unlocks `link_pull_request` for that repo and path, and tells the agent it may open the pull
request. `StartExecution` refuses the kind in SQL and in the service, and no code in `codefix` imports
the executor, so a `code_fix` cannot build an `ExecutionRequest`.

**Link, verify, track.** `link_pull_request` accepts only `https://<host>/<owner>/<repo>/pull/<n>` on
the collecting connector's own host. Vulngraph then reads the pull request itself and refuses unless
the repo is one it collects and equals the plan's repo, the pull request targets the repo's default
branch (the branch whose rules were read), and its changed files include the planned path or are under
it (a bounded list; a truncated list that does not show the path is refused, not assumed). Under
`vulngraph_approval` an approved, unexpired `code_fix` proposal for the same repo and path must exist,
its approver must still be an enabled admin with the authority they approved with (as the executor
checks), the pull request must have been opened after the approval and not be merged yet, and one
approval covers one pull request. The link is stored in `code_fix_links`, with the branch, the
pull request's opening time and its author.

A periodic job on the claims lane polls open and closed links (a closed one may be reopened; bounded
per run and by pull request age): state, merged, merge commit. On the poll that sees the merge it
reads the changed files again and records the merge only if it is still the linked change (same repo,
same branch, still changing the planned path); otherwise it records why in `poll_error` and credits
nothing. A link still unmerged after the 30-day window says "tracking stopped" rather than staying
"open". After the finding's resource is next seen in a sync, a finding resolved `fixed` after the
merge, with the resource seen after the merge too, gives the outcome `fixed`, shown as "resolved after
PR #N merged": that is correlation, not proof the pull request did it, and when several pull requests
of a finding merged only the latest is credited. A
finding still open after the pull request merged and the resource was seen a full settle window later
gives `merged_unchanged`, which flags the finding and the link. An outcome of `fixed` replaces a
flag. The claim recheck's outcome verification (`verified_by_outcome`) already credits an attested,
fresh `deploys_from` claim for a finding fixed after it was attested; the link does not add a second
path to a claim.

## Rejected options

- **Vulngraph opens the pull request with a write App.** A read-only credential stays the safest one
  to hold. Writing code needs Contents and Pull requests write on every repo the App can see, and a
  stolen key would then rewrite the estate's infrastructure code. It is deferred as optional future
  work: a separate, per-connector opt-in App whose pull requests are still gated the same way.
- **Always require Vulngraph's approval.** It doubles the review a protected repo already enforces,
  and people would learn to click through two prompts.
- **Never require it, because the agent's pull request needs review anyway.** An unprotected branch
  has no review: the agent's bot could merge its own change.
- **Trust the agent to report the pull request URL.** A URL is a claim. Vulngraph reads the pull
  request itself.
- **Read the review rule per pull request.** It would cost a call per link and miss what the branch
  enforced when the plan was made. The observed rule is a sweep old at most.

## Threat model

See [threat 31](../threat-model.md).

- An agent that opens pull requests without asking: Vulngraph cannot stop an agent with its own GitHub
  access. It stops short of promising that: the gate tells an honest agent when to wait, the
  repository's own branch protection is the control that binds a dishonest one, and an unprotected
  branch is reported as `unprotected` on the plan.
- A spoofed pull request link (another host, another repo, a lookalike URL, a pull request in a fork
  or to a non-default branch): refused because Vulngraph reads the pull request through its own App
  and compares repo, host, base branch and `html_url`.
- A pull request that touches other paths: allowed only alongside the planned path, never instead of
  it, and the count of other files is recorded and shown. Review on the default branch (and code
  owners, where required) covers those files; an approval in Vulngraph covers only the plan.
- Unknown protection: `unknown` reads as `vulngraph_approval`.
- A merge that changes nothing: flagged, not credited.

## Consequences

- One new read-only GitHub permission, **Pull requests: read**, for reading a linked pull request and
  its changed files (`GET /repos/{repo}/pulls/{n}` and `/files`). Nothing else is added: the review
  rule is read with Administration: read, which the branch-protection read already needs, and the
  rulesets that apply to the default branch come back in the same query. Without Pull requests: read
  `link_pull_request` refuses with the reason and the code-fix flow stops at the plan. See
  [identity and code connectors](../iam/identity-and-code-connectors.md).
- A repo whose protection is unknown goes through Vulngraph's approval, so a missing Administration
  grant makes every code fix wait for a person: slow but safe.
- Bypass actors and administrators not observed to be bound are warnings on `pr_review`; an unread
  bypass list fails closed to `vulngraph_approval`. Ruleset bypass actors need the same Administration:
  read grant.
- The pull request read uses an installation token limited to Pull requests: read on that one repo,
  reused until shortly before it expires. When two enabled GitHub connectors collect the same
  owner/name (github.com and an enterprise server), the read fails rather than guess the host.
- The link stores a pull request state that is a poll old. The finding and the merge are what count.
- Outcome credit is unchanged: a fix is credited to a declared claim only through the recheck.
