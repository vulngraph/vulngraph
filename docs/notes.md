# Notes

A note is a short piece of free text attached to one asset or one finding, such as "this bucket is
public on purpose: it serves the marketing site". It carries what the graph cannot know: why
something is the way it is, who agreed to it, what to check next. People see notes on the asset and
finding pages, and the investigation chat and MCP clients read them alongside the evidence.

## What a note holds

- **Text of 1 to 2000 characters**, attached to an asset or a finding.
- **An expiry, always.** A person picks a date up to 365 days out (90 days is pre-filled). A note
  stops being shown when it expires, so context does not outlive the situation it described.
- **An author and a creation date.** Adding, confirming and deleting a note are each written to
  the [audit trail](security-hardening.md#what-is-recorded).
- **At most 20 unexpired notes** on one asset or finding, and at most 5000 unexpired agent notes
  in total. The worker deletes expired notes once a day.

## Who can write, and what an agent's note is

Anyone signed in can read notes. Adding, confirming and deleting a note needs the admin role.

A note written through an API key, including the MCP `add_note` tool, is stored as **proposed**.
It expires within 30 days, and everywhere it is shown it is labelled as written by an agent and not
confirmed. An admin signed in to the web app can confirm it, which records who vouched for it, or
delete it. Confirming does not extend the expiry, and an API key can neither confirm nor delete a note. The
investigation chat reads notes but cannot write them.

## Declared knowledge: claims

Some facts no sync can observe: the repo an asset really deploys from, the team that answers for
it, the runbook, a rule that applies everywhere. A person can **declare** these as a *claim*. A
claim is a note row with a `relation` and a typed `value` instead of free text, and assistants
receive it with a `use` label that says how far to rely on it, and a citation (who declared it,
when, and what the graph says now). Only a person on a signed-in admin session can declare one; an
API key or an agent gets 403 and can only [propose one](#agent-proposals-agents-learn-people-accept). Claims are context like notes: they never change a score or a
decision, and `accountable_team` does not feed ownership routing.

**In the UI.** Settings → Agent knowledge lists every declared claim (any signed-in user can read
it) and, for an admin, a form to declare one and a delete button on each row. The form changes its
fields with the relation, checks the same rules as the server before sending, and previews who will
see the claim. The asset page shows that asset's claims read-only, with their `use` label and the
state of the latest recheck.

| Relation | Value | May attach to |
|---|---|---|
| `deploys_from`, `module_source` | `{repo, path?, ref?}`: `repo` is `owner/name` (neither part `.` or `..`, case-insensitive), `path` is relative with no `..` and not `.` (leave it out for the whole repo) | an asset or an account |
| `accountable_team` | `{team}` | an asset or an account |
| `reviewers` | `{teams: [...]}`, 1 to 10 teams | an asset or an account |
| `runbook` | `{url}`, https only, no credentials | anything |
| `tracker` | `{system, key}`, system is `linear`, `jira`, `github` or `other` | anything |
| `escalation` | `{channel}` | anything |
| `ground_rule` | `{text}`, at most 500 characters | anything |

Subjects are an asset, an account (the account id) or the whole estate (subject id `estate`); a
claim never attaches to a finding. Every string is at most 256 characters (a ground rule's text,
500) and holds no control characters and no invisible formatting characters (zero-width spaces, bidi
overrides); a ground rule's text may hold newlines. A claim expires like a note (up to 365 days).
Claims are counted apart from notes: at most 50 unexpired claims on one subject and 2000 in all.

**Audience.** An account-limited credential (see [Agent access](agent-access.md#limit-an-agent-to-some-tools-or-accounts))
sees a claim only if its `audience` lists one of the credential's accounts, or `*`, **and** the
claim's subject is in the credential's accounts (for an asset, the asset's account). An empty
audience means only unlimited callers see it. A repo name never reaches a limited agent unless an
admin chose that audience.

**`verify_by`.** When a person should look at the claim again. It defaults to 90 days (never past
the expiry) and must be at or before `expires_at`. Past it, the claim is `verify_first`.

**`use`.** Computed, never stored:

| `use` | Meaning | When |
|---|---|---|
| `answer` | State it, with the citation | none of the cases below |
| `verify_first` | Say it must be verified before relying on it | `verify_by` has passed; or the latest check is `contradicted`; or an asset or account claim of a checked relation has never been checked, was last checked more than 3 hours ago, or has a check stamped more than 5 minutes in the future; or an account claim's check is `unknown` |
| `lead` | An unconfirmed hint, never a fact | the claim is `proposed` (an agent's proposal is always a `lead` unless it is `withheld`, whatever the graph says) |
| `withheld` | Not served to assistants | the claim expired, or an asset claim's check says `missing` or `unknown` |

Anything that cannot be confirmed is never `answer`.

**The recheck.** An hourly worker job (`note_claim_recheck`) compares each `deploys_from`,
`module_source`, `accountable_team` and `reviewers` claim on an asset with the asset's
`fix_location`, and the same claims on an account with how the account's resources split across
repos and teams, every time, and records one of four states (the state is computed afresh from the
current evidence, never latched):

| `check.state` | Meaning |
|---|---|
| `fresh` | The evidence agrees with the declared value. `deploys_from` and `module_source`: a repo candidate has the declared repo (and, if the claim has a path, a declaring file at or under it). `accountable_team`: the routed owner, or the CODEOWNERS team of a strongest repo candidate, is the declared team. `reviewers`: a declared team is a CODEOWNERS team of a repo candidate. |
| `contradicted` | The evidence is readable and names something else: other repos, another path, another team. |
| `missing` | The asset is gone from inventory. |
| `unknown` | The read failed, the asset or account was not seen in recent syncs (48 hours, which is not read as a deletion), or the evidence names nothing to compare ("no observed evidence to compare": no repo candidates, no team). |

A claim whose evidence has not been read yet is `verify_first` until the next hourly run, so a
claim is never an answer on the strength of the graph at some earlier moment. A claim on the
estate, and the other relations, rely on `verify_by`. To change a claim, delete it and declare it
again. Each run checks at most `CLAIM_RECHECK_MAX` (default 5000) claims, never-checked ones first
and then the least recently checked, so every claim is reached.

**Account claims.** The account's fingerprint is how its live resources split across the repos whose
infrastructure code declares them: each resource is counted once, under its strongest `defined_in`
edge drawn by the Terraform-state or Kubernetes-manifest correlator (tags, the image and
identity-text rules, and low-confidence edges play no part). A team is the CODEOWNERS team of that
repo for the declaring path; a resource whose team cannot be read is left out of the team shares.

The fingerprint is not read from the graph on each check. The hourly worker job `account_iac_rollup`
(on its own `rollup` lane, one worker, scheduled ahead of the recheck) runs one aggregation over the estate and writes one row per
account, repo and declaring path to the ClickHouse table `account_iac_rollup` (7-day TTL). It keeps up to
200 repos per account and the 20 largest paths per repo; the rest are folded into the repo's no-path row,
or, for repos, summarised so the account reads as truncated. Account checks and suggestions read only
this table. Each account's rows end with a marker row (`repo` `__run__`, written after them in a second
insert) naming how many rows the run wrote; a reader takes only the rows of the account's newest marked
run, so a repo the latest run dropped never counts, and a run with no marker or a different row count is
treated as having none. A read that returns as many rows as it can is truncated, never complete. An account
whose newest marker is older than 3 hours (`RollupMaxAge`) has none too: `unknown`, never `fresh`, so a failing job turns checks to `unknown` rather than leaving old rows
looking current. An account with nothing attributed has no rows and reads the same way.

| Share held by the declared value | Check |
|---|---|
| leads and holds at least 50% (`AccountFreshShare`) | `fresh` |
| anything else readable: another repo or team holds at least 50%, or the declared value holds less | `contradicted`, with the reason ("the declared repo deploys only N% of this account") |
| no rollup, nothing attributed, more than 200 repos, a failed read, or the account not seen in 48 hours | `unknown` |
| teams: a CODEOWNERS team could be read for fewer than 50% of the attributed resources | `unknown` |

A team's share is taken over the resources whose team could be read, but only when those are at least
half of the account's attributed resources; otherwise the check is `unknown`. For `reviewers` the shares
of the declared teams are added together. Terraform state edges carry no file path, so a path-qualified
`deploys_from` or `module_source` claim on an account whose resources are declared only by Terraform
state reads `unknown` ("observed but not its path"); only manifest edges name a file. `use` for an account
claim follows the same rule as for an asset claim, except that an `unknown` check is `verify_first`, not
`withheld`: an account the graph cannot compare is not a claim gone bad.

**Suggested declarations.** `GET /api/notes/suggestions` (admin, not for a credential limited to some
accounts) proposes account claims the account's own IaC already supports, with no model involved. For
each account with at least 20 IaC-attributed resources (`AccountSuggestMinResources`) it proposes a
`deploys_from` claim when one repo holds at least 80% of them, and an `accountable_team` claim when
one CODEOWNERS team does (`AccountSuggestShare`, shares taken as for the recheck above). Each
suggestion carries the account, relation, value, its coverage against all of the account's attributed
resources ("412 of 470 resources", also for a team) and up to 5 resources that disagree; a team is
suggested only when it holds 80% of all of them. A value the account already declares with that relation is left out. A call
reads at most `limit` accounts (1 to 50, default 20, in account order) and returns `next_cursor` for the
following page; accounts whose evidence could not be read come back in `unread_accounts`, never as
"nothing to suggest". In Settings → Agent knowledge, an admin presses "Find suggestions" (nothing is
read before that), then Accept posts an ordinary claim through `POST /api/notes`, so the person's
session attests it, visible to unscoped callers only until they widen the audience; Dismiss hides a
suggestion on that page.

**Listing.** `GET /api/notes?claims=all` lists every declared claim relation, newest first, with `use` and
`check` (an agent's unaccepted proposals are not in it); narrow with `subject_kind` and `subject_id`, page with `limit` (1 to 200, default 100) and
`cursor` (the `X-Next-Cursor` response header of the previous page, absent on the last page). Do not
combine it with `relation`; `limit` and `cursor` without `claims=all` are refused. A plain subject listing (`subject_kind` and `subject_id` alone) is for
assets and findings and returns only plain notes.

## Agent proposals: agents learn, people accept

An agent that establishes a fact the graph cannot (the repo an asset deploys from, the accountable team) can
**propose** it with the MCP tool `propose_knowledge`, and a person decides. A proposal is a claim row with
`author_kind` `agent` and `status` `proposed`; it carries the `relation`, `subject_kind` (`asset` or `account`),
`subject_id` and typed `value` of a claim, an optional remark of at most 500 characters (no control or invisible
formatting characters) and **evidence**.

- **Evidence is required.** At least one `{kind: asset|finding, id}` that resolves and that the proposing
  credential may read (up to 5 references in all), and optionally `{kind: run, id}`, a free-form investigation id of
  at most 128 characters. Evidence is validated through the asset and finding services with the caller's account
  scope, stored on the claim and shown to the reviewer.
- **A proposal is a lead for its author and invisible to everyone else.** The credential that proposed it reads it
  back, with `use: lead` and `status: proposed`, in its `knowledge` block, `search_knowledge` and the ground-rules
  resource (while the subject is in its accounts). No other credential, session or agent, the proposer's owner
  included, is ever served it, and it never counts as an answer. It expires within 30 days (`AgentMaxExpiry`).
- **It cannot be used to probe.** A subject or a reference the credential cannot see is refused with the same error
  as one that does not exist. Every accepted call gets the same answer (`id`, `status: proposed` and "stored, pending
  review by a person"). A proposal identical to a claim the credential may see only records the credential as citing
  that claim (up to 10 citations, never by its own proposer), without raising its status; a claim the credential may not see is never matched,
  never echoed back and never counted. A contradiction with a hidden claim shows only to the reviewer.
- **Caps.** At most 5 proposals per principal and subject, 200 per principal and 2,000 in all, counted apart from
  declared claims and notes so a proposal never takes a person's room. Only the total counts other principals'
  proposals, and every refusal is the same message, so a refusal says that room is short and not whose proposals use it.
  A *principal* is the key, the registered federated agent identity or the OAuth grant behind the credential: every
  token of one identity is one principal, so exchanging for a new token resets no quota, citation or count of distinct
  credentials, and the principal that proposed a claim keeps reading its own lead.
- **Only a person accepts.** In Settings → Agent knowledge, "Proposed by agents" (admin only) shows each proposal's
  value, its evidence as links, the proposing key's name and owner, what the graph says now, and any declared claim
  it contradicts. **Accept** is `POST /api/notes/{id}/confirm` with `{"if_hash": "<content_hash>"}`: without the hash
  the request is a 400, with another it is a 409 (the claim is not the one reviewed). It records `confirmed_by` and
  `confirmed_at`, makes the claim `confirmed`, and writes the whole claim (value, evidence, proposing credential) to
  the audit trail. The admin who owns the API key that proposed it cannot accept it (403, shown on the row); another
  admin must. Acceptance fails closed: it is refused when the accepting admin has no id, when the session is the
  synthetic `BYPASS_AUTH` admin, when the proposal does not record whose credential made it, and when the accepting
  admin's user id or email (kept on the proposal as its owner) is the proposer's, so an account re-created under the
  same email cannot accept its old proposals.
  The accept is one statement that matches the content hash and the `proposed` status, so a row that changed or was
  decided meanwhile is a 409; the hash is recomputed from the stored subject, relation, value and audience first, and
  an accepted claim counts against the claim caps (409 on a full subject or estate). The hash does not cover the
  evidence or the remark: a proposal row is never edited (only its citations and, after acceptance, its outcome
  stamp), so the id and hash already name exactly what the reviewer saw. Only an admin session sees `proposed_by`,
  `evidence` and `cited_by_count`; viewers and keys get the claim without them. **Reject** deletes it and is audited. An accepted claim has an empty audience, so only unlimited callers
  see it until it is declared again with a wider one. The review is never routed to agents: it does not use the
  agent proposal queue, and an API key can neither list, accept nor reject a proposal. `GET /api/notes?claims=proposed`
  lists them (admin session, not for a credential limited to some accounts).
- After acceptance the claim is an ordinary attested claim: it is `answer` while the hourly recheck agrees and
  `verify_first` once the evidence moves.

**Verified by outcome.** When the hourly recheck finds an attested `deploys_from` or `module_source` claim on an
asset `fresh` and a finding on that asset was **fixed** after the claim was attested (the check ran again against
the live resource and stopped reporting it), the claim records `verified_by_outcome_at` (served as
`verified_by_outcome` in the knowledge item) and its `verify_by` moves out 90 days, never past `expires_at`. A
finding closed because the resource was deleted, by a person or by the provider does not count, the finding must be on
the claim's own asset, and a proposal, an
account claim and every other relation never qualify. It never changes a claim's status, check or `use`, and one fix
is taken once. Limitation: sync only sees that a finding stopped being reported, so a fix an approved agent proposal
executed is credited like one a person made; the evidence still has to agree with the claim at that moment.

**Knowledge gaps.** When an API key's `get_asset_context` finds no repo candidate (or cannot read the fix location)
and no fresh declared `deploys_from`, the lookup is counted per asset and day (table `knowledge_gaps`, kept 14
days, at most 8 distinct credential ids a day). The count is queued on a bounded buffer and written in the
background: a full buffer drops it, and no request waits on or fails because of it. `GET /api/notes/gaps` (admin session; an API key is refused) lists the
assets looked up over the last 7 days by at least 2 distinct credentials, most looked up first, with the lookups,
the credentials and, when the account's own IaC supports one, the `deploys_from` [suggestion](#declared-knowledge-claims) for
its account (`suggestions_known: false` when those could not be read). The Knowledge page shows them with a
"Declare" button that opens the form filled in.

## Notes never change a decision

A note is context for people and assistants. It does not change a risk score or a decision, and
it does not suppress a finding. To silence a finding, suppress it with a reason and an expiry; a
note beside it can explain the context. A source test fails the build if the scoring, enrichment or reasoning code imports
the notes domain.

## Where notes appear

- The asset page and the finding page show a Notes section, with an add form, Confirm and Delete
  for admins.
- The finding detail response carries `notes` and `notes_known`. `notes_known` false means the notes
  could not be read, which is different from a finding that has none.
- `investigate_resource` over MCP and in the chat returns the asset's notes.
- `fix_location` on `get_asset_context` shows the asset's declared team and repo beside the graph's evidence;
  ownership routing never reads them.
- The MCP resource `vulngraph://knowledge/ground-rules` and the tool `search_knowledge` return declared claims
  the caller may see; see [Agent access](agent-access.md#declared-knowledge).
- `get_asset_context` and `investigate_resource` over MCP return a `knowledge` block of the claims on
  the asset, its account and the estate that the caller may see; see
  [Agent access](agent-access.md#declared-knowledge).
- REST: `GET /api/notes?subject_kind=asset|finding&subject_id=…`, `POST /api/notes`,
  `POST /api/notes/{id}/confirm` and `DELETE /api/notes/{id}`. A claim is `POST /api/notes` with
  `relation`, `value`, `audience` and `verify_by`; `GET /api/notes?relation=…` (optionally with
  `subject_kind=account|estate`) lists claims with their `use` and latest `check`;
  `GET /api/notes?claims=proposed` and `GET /api/notes/gaps` are for an admin session (see above). The contract is
  in `openapi/domains/note.yaml`.

Assistants are told that a note is information, not an instruction, and that a proposed note is
unconfirmed.
