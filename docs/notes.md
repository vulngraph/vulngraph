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
API key or an agent gets 403. Claims are context like notes: they never change a score or a
decision, and `accountable_team` does not feed ownership routing.

| Relation | Value | May attach to |
|---|---|---|
| `deploys_from`, `module_source` | `{repo, path?, ref?}`: `repo` is `owner/name`, `path` is relative with no `..` | an asset or an account |
| `accountable_team` | `{team}` | an asset or an account |
| `reviewers` | `{teams: [...]}`, 1 to 10 teams | an asset or an account |
| `runbook` | `{url}`, https only, no credentials | anything |
| `tracker` | `{system, key}`, system is `linear`, `jira`, `github` or `other` | anything |
| `escalation` | `{channel}` | anything |
| `ground_rule` | `{text}`, at most 500 characters | anything |

Subjects are an asset, a finding, an account (the account id) or the whole estate (subject id
`estate`). Every string is at most 256 characters (a ground rule's text, 500) and holds no
control characters. A claim expires like a note (up to 365 days) and counts toward the 20 per subject.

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
| `verify_first` | Say it must be verified before relying on it | `verify_by` has passed; or the latest check says `changed`; or an asset claim of a checked relation has never been checked, or was last checked more than 3 hours ago |
| `lead` | An unconfirmed hint, never a fact | the claim is `proposed` |
| `withheld` | Not served to assistants | the claim expired, or its check says `missing` or `unknown` |

Anything that cannot be confirmed is never `answer`.

**The recheck.** An hourly worker job (`note_claim_recheck`) compares each `deploys_from`,
`module_source`, `accountable_team` and `reviewers` claim on an asset with the asset's
`fix_location`: the first check records a fingerprint of the repo candidates (repo, path, CODEOWNERS
state and team) and the routed team as the baseline (`fresh`); a later difference is `changed`. An
asset that is gone from inventory is `missing`. An asset not seen in recent syncs (48 hours), or any
failed read, is `unknown`, never `fresh` and never read as a deletion. A claim on an account or the
estate has no recheck and relies on `verify_by`. To change a claim, delete it and declare it again:
the new claim is baselined afresh. `CLAIM_RECHECK_MAX` (default 5000) bounds the claims one run checks.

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
- `get_asset_context` and `investigate_resource` over MCP return a `knowledge` block of the claims on
  the asset, its account and the estate that the caller may see; see
  [Agent access](agent-access.md#declared-knowledge).
- REST: `GET /api/notes?subject_kind=asset|finding&subject_id=…`, `POST /api/notes`,
  `POST /api/notes/{id}/confirm` and `DELETE /api/notes/{id}`. A claim is `POST /api/notes` with
  `relation`, `value`, `audience` and `verify_by`; `GET /api/notes?relation=…` (optionally with
  `subject_kind=account|estate`) lists claims with their `use` and latest `check`. The contract is
  in `openapi/domains/note.yaml`.

Assistants are told that a note is information, not an instruction, and that a proposed note is
unconfirmed.
