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

**In the UI.** Settings → Knowledge & Skills lists every declared claim (any signed-in user can read
it) and, for an admin, a form to declare one and a delete button on each row. The form changes its
fields with the relation, checks the same rules as the server before sending, and previews who will
see the claim. The asset page shows that asset's claims read-only, with their `use` label and the
state of the latest recheck.

| Relation | Value | May attach to |
|---|---|---|
| `deploys_from`, `module_source` | `{repo, path?, ref?}`: `repo` is `owner/name` (neither part `.` or `..`, case-insensitive), `path` is relative with no `..` and not `.` (leave it out for the whole repo) | an asset or an account |
| `accountable_team` | `{team}` | an asset or an account |
| `environment` | `{label, tier}`: a team-defined label such as `customer-dedicated` or `sandbox`, and `tier` `prod`, `staging` or `dev` | an asset or an account |
| `reviewers` | `{teams: [...]}`, 1 to 10 teams | an asset or an account |
| `runbook` | `{url}`, https only, no credentials | anything |
| `tracker` | `{system, key}`, system is `linear`, `jira`, `github` or `other` | anything |
| `escalation` | `{channel}` | anything |
| `ground_rule` | `{text}`, at most 500 characters | anything |

Subjects are an asset, an account (the account id), a repo (`owner/name`, stored lower case; only
`reviewers`, `runbook`, `tracker`, `escalation` and `ground_rule` attach to one) or the whole estate (subject
id `estate`); a claim never attaches to a finding. Every string is at most 256 characters (a ground rule's text,
500) and holds no control characters and no invisible formatting characters (zero-width spaces, bidi
overrides); a ground rule's text may hold newlines. A claim expires like a note (up to 365 days).
Claims are counted apart from notes: at most 50 unexpired claims on one subject and 2000 in all.

**Audience.** An account-limited credential (see [Agent access](agent-access.md#limit-an-agent-to-some-tools-or-accounts))
sees a claim only if its `audience` lists one of the credential's accounts, or `*`, **and** the
claim's subject is in the credential's accounts (for an asset, the asset's account). An empty
audience means only unlimited callers see it. A repo name never reaches a limited agent unless an
admin chose that audience. A repo or estate claim is in every credential's scope, so its audience alone
decides: a limited credential sees it only when the audience is `*` or one of its accounts.

**`verify_by`.** When a person should look at the claim again. It defaults to 90 days (never past
the expiry) and must be at or before `expires_at`. Past it, the claim is `verify_first`.

An `environment` claim is a declaration, not an observed environment classification: `NeedsCheck`
is false, so it relies on `verify_by`, not an hourly graph check. The UI renders the value as
`<label> (→ <tier>)` when the label and tier differ, otherwise just the label. An agent's proposed environment remains a `lead` until a person confirms it.
`propose_knowledge`, `search_knowledge` and `list_notes` expose the typed relation and value.

**`use`.** Computed, never stored:

| `use` | Meaning | When |
|---|---|---|
| `answer` | State it, with the citation | none of the cases below |
| `verify_first` | Say it must be verified before relying on it | `verify_by` has passed; or the latest check is `contradicted`; or an asset or account claim of a checked relation has never been checked, was last checked more than 3 hours ago, or has a check stamped more than 5 minutes in the future; or an account claim's check is `unknown` |
| `lead` | An unconfirmed hint, never a fact | the claim is `proposed` (an agent's proposal is always a `lead` unless it is `withheld`, whatever the graph says; an account claim read from a repo's file is a `lead` until a person accepts it or the account rollup agrees, see [Repo files](#repo-files-vulngraphcontextyaml)) |
| `withheld` | Not served to assistants | the claim expired, or an asset claim's check says `missing` or `unknown`, or the repo file a claim was read from could not be read |

A current, human-confirmed claim with an `unobserved` check can be an `answer`, cited as a declaration rather than independently verified evidence. A proposed claim remains a lead unless the account evidence confirms a repo-file declaration.

**The recheck.** An hourly worker job (`note_claim_recheck`) compares each `deploys_from`,
`module_source`, `accountable_team` and `reviewers` claim on an asset with the asset's
`fix_location`, and the same claims on an account with how the account's resources split across
repos and teams, every time, and records one of five states:

| `check.state` | Meaning |
|---|---|
| `fresh` | The evidence agrees with the declared value. `deploys_from` and `module_source`: a repo candidate has the declared repo (and, if the claim has a path, a declaring file at or under it). `accountable_team`: the routed owner, or the CODEOWNERS team of a strongest repo candidate, is the declared team. `reviewers`: a declared team is a CODEOWNERS team of a repo candidate. |
| `contradicted` | The evidence is readable and names something else: other repos, another path, another team. |
| `missing` | The asset is gone from inventory. |
| `unobserved` | Readable evidence neither confirms nor contradicts the declaration. A current human-confirmed claim can be answered with its citation, explicitly as declared. |
| `unknown` | The read failed, evidence is incomplete or unread, or the asset or account was not seen in recent syncs (48 hours, which is not read as a deletion). A previously contradicted claim with no current `defined_in` edges stays unknown. |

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
| current complete repo evidence names no repo, or names the declared repo without its path | `unobserved` |
| no rollup, nothing attributed, more than 200 repos, a failed read, or the account not seen in 48 hours | `unknown` |
| teams: a CODEOWNERS team could be read for fewer than 50% of the attributed resources | `unknown` |

A team's share is taken over the resources whose team could be read, but only when those are at least
half of the account's attributed resources; otherwise the check is `unknown`. For `reviewers` the shares
of the declared teams are added together. Terraform state edges carry a path when the complete repository read
identifies a unique declaring file (or the local call site for a remote module). Ambiguous or incomplete
reads leave the path empty. A path-qualified claim with no observed path can be `unobserved`.
`use` for an account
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
"nothing to suggest". In Settings → Knowledge & Skills → Proposals & Leads, an admin presses "Find suggestions" (nothing is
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
`author_kind` `agent` and `status` `proposed`; it carries the `relation`, `subject_kind` (`asset`, `account`, `repo` or `estate`),
`subject_id` and typed `value` of a claim, an optional remark of at most 500 characters (no control or invisible
formatting characters) and **evidence**. Account-limited credentials cannot propose repo or estate subjects;
relation-specific subject rules still apply.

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
- **Only a person accepts.** Inbox (`/decisions`) surfaces Knowledge proposals and links to their review. In Settings → Knowledge & Skills → Proposals & Leads, "Proposed by agents" (admin only) shows each proposal's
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
  `evidence` and `cited_by_count`; viewers and keys get the claim without them. **Reject** deletes it and is audited. An accepted claim keeps the audience it was proposed with (an
  agent's proposal has none, so only unlimited callers see it) unless the reviewer chooses one: `audience` in the
  accept body (`["111", "222"]`, `["*"]`, or `[]` for unlimited callers only), which the review page offers on an
  account or estate claim, and which replaces the audience in the claim's hash and in the audit row (the atomic accept
  still matches the hash that was reviewed). The review is never routed to agents: it does not use the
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

## Repo files: `.vulngraph/context.yaml`

A repo can say how work in it is done and which accounts it deploys, in `.vulngraph/context.yaml` on its
**default branch**. The GitHub collector reads it the way it reads CODEOWNERS (HEAD of each non-archived repo, 50 repos
to a GraphQL query, one blob each), never from a pull request or any other branch, and stamps the repo asset with what it
found. The hourly worker job `note_context_sync` (on the `claims` lane, ahead of the recheck) turns that into claims whose
`author_kind` is `sync`, `origin` is `sync:github`, and `anchor` is the file's blob SHA. Reading the file needs nothing
beyond the repository contents permission the collector already uses for CODEOWNERS.

```yaml
version: 1
audience: []            # optional: ["*"] or account ids; empty shows the claims to unlimited callers only
reviewers: [team-a]
runbook: https://wiki.example.com/net
tracker: {system: linear, key: NET}
escalation: "#net-oncall"
rules:
  - "Never fix in the console; open a PR against this repo"
deploys:                # leads unless attested or observed
  - account: "111122223333"
    path: envs/prod
```

`version` must be `1`. Unknown keys are ignored and counted, and a key written twice is skipped and counted (the first stands). With `*` in
the audience, the other entries mean nothing and are counted as skipped. Each entry is checked by the same validators as a claim
declared by hand (control and invisible characters, https URLs without credentials, the tracker systems, at most 10
reviewer teams, 500-character rules, an account id, a relative path with no `..`); one that does not validate is skipped
and counted, and the rest of the file is kept. Quote an account id, so YAML does not read it as a number.

| Key | Becomes | Served as |
|---|---|---|
| `reviewers`, `runbook`, `tracker`, `escalation` | the claim of that relation on the repo (`repo` subject) | `answer` while the blob SHA is unchanged, the file is read, and the repo is the strongest `fix_location` candidate for the asset (below) |
| `rules` | one `ground_rule` per entry, scoped to the repo (subject kind `repo`, id `owner/name`) | `answer`, as above |
| `deploys` | a `deploys_from` claim on the account, with `repo` set to this repo and the entry's `path`; at most 5 entries (the rest are skipped and counted) | `lead` |

**Which assets a repo speaks for.** A repo's claims appear in the `knowledge` block of an asset whose `fix_location` names the repo, but
they are an `answer` only when the repo is in the strongest confidence tier of that asset's candidates, or when an accepted or
observed `deploys_from` claim on the asset's account names it. A weaker candidate (a shared module, say) can only lead: a repo
that merely appears among an asset's candidates cannot put rules or a runbook into its answers.

**What a file may say.** Only about its own repo. A file cannot name another repo, declare an estate rule, or say that
another repo deploys an account; those entries have no place in the schema, and the sync stores nothing else even if the
stored metadata held it (`TestSyncedClaim_RefusesWhatAFileMayNotDeclare`). Anything about an account is a `lead`: a
low-trust repo must never declare itself the owner of production. A `deploys` lead becomes an `answer` only when a person
accepts it in the review queue (Settings → Knowledge & Skills → Proposals & Leads → Leads from repo files; the reviewer chooses its audience), or when
the graph agrees: the hourly recheck compares it with the account's IaC rollup, and a repo that leads the account with at least
50% of its attributed resources reads `fresh` ([account claims](#declared-knowledge-claims)). A rollup that disagrees or cannot
say leaves it a lead, and an agent's proposal is never lifted that way.

**Which repo it is.** The collector stamps the repo's GitHub node id (`context_repo_id`) beside the name, and every claim
records it. A repo that was deleted and created again under the same name has another id: the claims and acceptances of
the one before are retired, and what the new file declares comes back as leads, repo facts included, for a person to
accept. A claim the sync cannot tie to a node id (a file read with no id) is unread, not trusted.

**Saying no.** Deleting a claim a file declares writes a tombstone for that value at the file's blob SHA: the sync does not put
it back while the file still holds it at that blob. At a new blob, or once the value has left the file and returned, it may
come back, but as a lead for review, never as an answer. A tombstone is forgotten when the value leaves the file. To stop
reading a repo's file altogether, an admin ignores the repo (Settings → Knowledge & Skills → Proposals & Leads → Repo context files, or
`PUT /api/notes/context-repos` with `{"repo": "owner/name", "ignored": true}`): its claims are retired at once, nothing is
derived from its file, and the choice is kept until it is turned off. Leads from files are listed apart from agents'
proposals (`GET /api/notes?claims=proposed&origin=file`; `origin=agent` is the default) so they cannot push those out of the
queue.

**When the file changes.** The claims are derived again from the new blob. A value the file still declares keeps its row,
its identity and any acceptance, and is re-anchored to the new SHA; a value that changed is retired and added as a new
claim (so a changed `deploys` entry loses its acceptance); a value the file dropped is retired. A claim nobody has accepted
follows the file's `audience`; an accepted one keeps the audience its reviewer chose. When the file is deleted (the repo was
read and has none), or the repo leaves the inventory, every claim it declared is retired. A person who rejects a `deploys` lead
deletes it, and it comes back at the next read while the file still says so: remove the entry from the file.

**An unreadable file is not a deleted one.** When the sweep cannot read the file (an API error, a rejected batch, a
repo it did not ask about, a row not seen for 48 hours, stored claims that do not decode) the state is `unread`: nothing
is retired, the claims are marked unread and their check is `unknown`, so they are `withheld` until the file is read
again. Only a read that finds no file retires claims (`TestApplyRepoContext_UnreadableIsNotDeleted`,
`TestNoteContextSync_UnreadIsNeverRetired`). A claim lasts 30 days from the last read, so a repo that is never read
again lapses by itself; archived repos are not read.

**Bounds.** At most 64 KiB per file (a larger one is dropped whole, not cut, and counted), at most 50 claims per file (the
rest are skipped and counted), a single YAML document with no anchors or aliases, at most 4,000 values nested at most 6
deep. The repo asset carries `context_file` (`present`, `absent` or `unread`), `context_sha`, `context_skipped` (entries
skipped, a file dropped whole counting as one, with `context_reason`) and `context_ignored` (unknown keys), beside its
CODEOWNERS state. Claims read from files do not count against the 50-per-subject and 2,000-claim caps or the proposal
caps, which are for people and agents.

**Who sees them.** The claims on a repo are visible to unlimited callers, and to a credential limited to some accounts
only when the file sets `audience` to `*` or one of its accounts (an account `deploys` lead also needs the account in its scope).
They appear in the `knowledge` block of an asset whose `fix_location` names the repo as a candidate (`get_asset_context`
and `investigate_resource`; a credential limited to some accounts gets no `fix_location` and so none of its repos'
claims in an asset's block, and `repo_claims_unknown: true` says the repos that declare the asset could not be read), in
`search_knowledge` (`subject_kind: repo`), and in `GET /api/notes?claims=all`. The Knowledge page shows where each came
from. Repo claims are context like every claim and never feed ownership routing or a score.

## Export and import

Settings → Knowledge & Skills has Export and Import buttons (admin, signed-in session only; not for a credential limited to
some accounts). `GET /api/notes/export` returns every claim a person declared or accepted, as YAML grouped by subject;
plain notes, agents' proposals and claims read from repo files (their source is the file) are not in it.
`POST /api/notes/import` takes that YAML (at most 2 MiB, one document, no anchors or aliases, at most 120,000 value-starting bytes counted before it is parsed, 500 claims read) and
creates **each entry as a proposal** in the review queue, authored by the importer as a person. Each entry is checked as a
claim declared by hand and skipped, with its reason in the response, when it does not validate, when the same claim is
already declared or already waiting, or when the review queue is full (5 per subject for the importer, 2,000 in all; imports share a
200-proposal allowance per person). An import declares nothing, never bulk-attests, and its proposals are served to no
assistant until accepted. Another admin accepts them one by one with each claim's `content_hash`; the importer cannot accept
their own import (the rule that stops the owner of an agent's key accepting its proposals, keyed on the user id). An
imported claim expires and needs its `verify_by` after 90 days.

```yaml
version: 1
subjects:
  - kind: account
    id: "111122223333"
    claims:
      - relation: deploys_from
        value: {repo: acme/net, path: envs/prod}
        audience: ["111122223333"]
```

## Notes never change a decision

A note is context for people and assistants. It does not change a risk score or a decision, and
it does not suppress a finding. To silence a finding, suppress it with a reason and an expiry; a
note beside it can explain the context. A source test fails the build if the scoring, enrichment or reasoning code imports
the notes domain.

## Where notes appear

On Finding Detail, **Teach Vulngraph** lets an admin fill missing context inline, including an
environment using a single preset click. **Continue with my agent** copies a prompt for the finding;
it does not open a pull request or modify the cloud.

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
- REST: `GET /api/notes/export` and `POST /api/notes/import` (see [Export and import](#export-and-import)),
  `GET /api/notes?subject_kind=asset|finding&subject_id=…`, `POST /api/notes`,
  `POST /api/notes/{id}/confirm` and `DELETE /api/notes/{id}`. A claim is `POST /api/notes` with
  `relation`, `value`, `audience` and `verify_by`; `GET /api/notes?relation=…` (optionally with
  `subject_kind=account|estate`) lists claims with their `use` and latest `check`;
  `GET /api/notes?claims=proposed` and `GET /api/notes/gaps` are for an admin session (see above). The contract is
  in `openapi/domains/note.yaml`.

Assistants are told that a note is information, not an instruction, and that a proposed note is
unconfirmed.
