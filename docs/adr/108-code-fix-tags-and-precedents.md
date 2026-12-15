# ADR 108 — Agents tag their pull requests so Vulngraph finds them, and earlier fixes become leads

**Status:** accepted (2026-12-15) · extends ADR 107, within ADR 087 (no autonomous remediation)

## Context

ADR 107 has the agent open a pull request and call `link_pull_request`. Two things were left
undone. An agent that forgets the call leaves a pull request Vulngraph never learns of, and the
finding it fixes is never tracked. And Vulngraph credits fixes ("resolved after PR #N merged") but
forgets them: the next finding of the same check starts from nothing, though the estate already
holds a worked answer.

## Decision

**Tags.** `plan_code_fix` gives an admin agent a tag where GitHub's review is the approval (and
`propose_code_fix` gives one for the proposal, where a person approves): a suggested branch
`vulngraph/fix-<check>-<first 10 characters of the token>` and a trailer line
`Vulngraph-Fix: <token>` for the pull request body only (never a commit message: a pushed commit shows the token before the pull request exists, the one window a decoy could use). The token is 160 random
bits, stored in `code_fix_tags` with the finding, repo and path of the plan, the proposal when there
is one, the credential it was issued to and the admin behind it with their authority at the time.
Asking again returns the same tag; a finding has at most five outstanding; a tag lives 14 days.

**A tag is a pointer, never authority.** It says which pull request to look at, nothing about
whether to believe it. Discovery lists the open pull requests of repos that have an outstanding tag
and matches a pull request whose head branch equals the suggested branch, or (for a tag issued without a
proposal) whose body has the trailer line, opened no earlier than the tag, **only when its head is in
the planned repo itself** (a fork's pull request is
anyone's, and a token read from a public pull request is no secret). A match goes through the same
code as `link_pull_request` (`linkPR`): the plan as it stands, the repo's host, the gate and, under
`vulngraph_approval`, the approved proposal with its approver's authority, the pull request opened
after the approval and not merged, one pull request per proposal, the default branch, the planned
path, the staleness bound and the per-finding cap. On top of that, the plan must still send the fix
where the tag was issued for, and the admin the tag was issued to must still be an enabled admin
with the authority they had. If two open pull requests carry one tag, neither is linked (the log says so); `link_pull_request`
names the right one. A tag is issued only to a credential allowed `link_pull_request`, and at
discovery that credential must still exist, be unexpired, unrevoked or enabled, be admin, not be limited to some accounts since (as `plan_code_fix` refuses such a credential),
and still be allowed the tool. An unknown token matches nothing; a refused match leaves the tag, to be
looked at again after an hour. The link is recorded as `auto-discovery`.

**Bounded reads.** Discovery runs in the tracking job, before the poll. It reads at most 200
outstanding tags, lists at most 20 repos (the longest unscanned first, stamped before the listing is read so an unreadable repo cannot starve the rest), and per repo three pages of
100 open pull requests, `GET /repos/{repo}/pulls?state=open`. That endpoint needs only
**Pull requests: read** (GitHub's permissions table lists it at read, with no additional
permission), the grant ADR 107 already added, and the same repo-scoped, cached installation token
reads it. The search API is not used. More than 300 open pull requests in one repo means a tagged
one may be missed; the log says so, and `link_pull_request` still works. A pull request that merges
between two runs (ten minutes) is not discovered: it would be refused as already merged.

**Precedents.** When a merge is credited, the finding becomes a row in `code_fix_precedents`:
the check, the repo and path, the pull request, the files it touched (at most 20, read when it
merged), when it merged and the account of the resource. The row is stored before the outcome, so
a failed write is retried. `plan_code_fix` and `get_asset_context` show up to three recent
precedents of the same check, the closest first (same repo, then shared leading directories),
with how that check's recorded fixes split by channel. Every precedent is a `lead`: "previously fixed
like this", never an answer, and its repo, path, files and action are data.

**Channels.** One row per fixed finding, the strongest channel winning:
- `pr`: a linked pull request merged, the finding resolved after it and the resource was seen after it.
- `executor`: an approved proposal was executed, the finding resolved as fixed after the execution
  and the resource was seen after it (the next sync confirms it). Judged for 30 days after the run.
- `out_of_band`: the finding resolved as fixed with no credited pull request and no execution, after
  the code-fix flow had linked a pull request to it. A pull request credited later replaces it.

**Scope.** A credential limited to some accounts sees no `pr` precedent (a repo belongs to no
account, as with `plan_code_fix`) and no precedent in another account; the split counts only what it
may see and `scope_limited` says something was left out. Precedents that cannot be read are
`known: false` with a reason, never an empty list.

## Rejected options

- **Trust the token.** A token read from a pull request is public. Linking on it alone lets anyone
  who can open a pull request claim a finding, or spend a proposal's one link.
- **Search the issues API for the token.** It needs a different rate budget and ignores the
  repo-scoped token; listing the repos that have a tag is bounded and cheaper.
- **A deterministic token (an HMAC of the plan).** It needs no table, but cannot be revoked or
  expire, and cannot say who it was issued to.
- **Estate-wide `out_of_band`.** Counting every finding resolved without Vulngraph needs a scan of
  resolved findings; the first version counts only those the flow engaged with.

## Consequences

- Two tables (`code_fix_tags`, `code_fix_precedents`) and two columns on `code_fix_links`
  (migration 00038). No new GitHub permission.
- A revised proposal supersedes the one its tag was issued for, so its tag is not honoured: link
  the pull request with `link_pull_request` and the new `proposal_id`.
- Precedents begin when this ships: pull requests credited before it have no stored check or files.
- The worker now needs the approver lookup and a reader of proposals (`workerProposals`), because
  discovery checks them with no caller signed in.
