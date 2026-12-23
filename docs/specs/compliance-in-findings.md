# Compliance controls as a Findings view — spec

**Status:** draft
**Author:** Flipmonster
**Date:** 2026-12-23
**ADR:** [110](../adr/110-compliance-is-a-findings-view.md) (proposed)

## Problem

The top-level **Posture** tab (`frontend/src/components/AppShell.tsx:33`, route
`/compliance`, `routes/Compliance.tsx` + `routes/ComplianceRequirements.tsx`) is a read-only
scoreboard. It reads as noise because nothing on it can be acted on. Checked against
`public/main` at 4065a319:

1. **Its "failing" ignores what people already decided.** A control fails when any mapped
   check has an open finding (`compliance/service.go:156` `controlState`). "Open" comes from
   `openFindingsCTE` + `notVerifiedDead` (`finding/repo.go:619-657`): unresolved, not
   alert-only, resource not provably dead. A suppression (`finding_suppressions`, Postgres,
   `migrations/postgres/00001_init.sql:437`) is never read. Enrichment scores a suppressed
   finding into the monitor band (`enrich/consistency.go:144-146`), and Home lists only
   non-monitor clusters (`routes/Home.tsx` `topClusters`). So Home can show nothing to fix
   while controls fail on findings an admin has already suppressed.
2. **The drill-down is not exact.** A control links to Findings with `?view=all&q=<check_id>`
   (`Compliance.tsx:103-105`). `q` is a client-side substring match over the pages already
   fetched (`Findings.tsx:731-737`): it can match other checks, and misses rows not yet
   loaded. `GET /api/findings` takes one `check_id` (`finding/handler.go:133`,
   `finding/domain.go:303`), so a control with several checks cannot be listed at all.
3. **Home miscounts.** `failCount = total − passing` (`Home.tsx:92`) adds partial and
   not-assessed controls to "failing". `Coverage.Failing` already exists
   (`compliance/domain.go:125`).
4. **Every read recomputes from scratch.** `Service.Compute` (`compliance/service.go:87`)
   runs `DistinctCheckIDs` (10 s timeout, `finding/repo.go:661`) and the inventory sample
   read, a four-level nested `argMax` over `assets` (`compliance/repo.go:51-85`, 30 s timeout
   at `:103`). The Posture page, the Home tile, MCP `get_compliance` (`mcp/mcp.go:280-285`) and
   chat (`chat/service.go:629-636`) each call it, and the framework endpoints repeat both reads
   (`service_requirements.go:150`). There is no cache and no singleflight.
5. **"Posture" means four things:** the nav tab, the Home H1 "Security posture"
   (`Home.tsx:144`), the Findings source filter "Posture checks" (`Findings.tsx:50,80`), and
   node, IaC and DSPM posture in the code and docs.

### What exists to build on

- **Suppress** (admin, `httpsrv/server.go:295-301`): per finding, reason and expiry are
  required, `MaxExpiry` 365 days (`suppress/domain.go:45`), 30 days on an API key
  (`:52`), and a `FindingGate` refuses API keys on findings that need a person
  (`suppress/service.go:71`). Also bulk suppress and unsuppress by `finding_ids`
  (`suppress/handler.go:163-203`, with no cap on ids), review and renew, carry-forward to a
  superseding finding (`service.go:289`), expiry notices, a Suppressions list in Settings,
  and `audit_events` rows `suppress.*` (`domain.go:101-115`).
- **Resolve** (admin, `server.go:298`, `finding/handler.go:242`): a manual close with a
  reason (`ReasonManual`), audited.
- **None of these exist:** "dismiss" or "accepted risk" for findings, a suppression rule
  scoped by check, account or environment, or select-all-matching. A suppression keys on
  `finding_id` (the primary key), so a finding that appears later is never covered.
- **Findings UI:** the views are Must fix, Start here and All (`Findings.tsx:93-97`). The
  default grouped view is per-check clusters. The flat `InstanceView` has bulk suppress
  over the rows it has loaded (`Findings.tsx:739-745`). A suppressed row stays in the list,
  dimmed and flagged `is_suppressed`, with `suppression_known=false` when the Postgres
  lookup fails (`finding/handler.go:176-218`).
- **Auditor CSV:** `GET /api/compliance/frameworks/{id}/export`, analyst and above
  (`server.go:372`), one row per requirement, with `failing_resources` from
  `finding.OpenResourcesByCheck` (`finding/repo_compliance.go:30`), which uses the same CTE.

## Goals

1. Compliance becomes a **Compliance** tab inside Findings, with *By control* and *By
   framework* views. Each control and requirement links to the exact findings behind it in
   the normal Findings list, so the existing actions apply there.
2. **One definition of a control's state** serves the view, Home, REST, MCP and chat. It
   counts the same findings the drill-down lists, and it respects suppression.
3. A **control-level exception** built on suppression: admin-only, session-only, audited,
   reversible, with a reason and an expiry. An excepted control is never shown as passing.
4. Every surface reads one shared snapshot, cached with singleflight.
5. "Posture" is no longer a nav label. API paths and MCP tools stay stable, and every
   change is additive.

## Non-goals

- Frozen point-in-time reports, trends or history (ADR 019). ADR 110 proposes withdrawing it.
- Letting score band or exposure tier change a control's state. A misconfiguration fails a
  control whatever its risk score. The view shows the worst band so a person can see why
  Home is quiet.
- New frameworks, new mappings or new checks. Exceptions per requirement that cannot be
  written as a set of checks.
- An MCP or API-key path that creates exceptions.

## Design

### 1. One state definition (`compliance`)

For each mapped check, from one snapshot:

| Check state | Condition |
|---|---|
| failing | ≥ 1 **open** finding not covered by an active suppression |
| excepted | 0 such findings, and ≥ 1 open finding under an active suppression |
| evaluated / unevaluable / absent / out of scope | as today (`assessedChecks`, `classify`) |

"Open" stays `openFindingsCTE` + `notVerifiedDead`. Precedence for a control is:
**failing > excepted > not_assessed > partial > passing**, where the last three keep
today's rule. `excepted` is a new state value. `passing` is `false` for it, and the
counts gain `excepted`. A requirement (ADR 093) gains the same `excepted` state, with
precedence **failing > excepted > unknown > passing**, and `manual` unchanged. A
requirement that is excepted is never counted as passing in the summary, the UI or the CSV.

**Reads.** `SuppressionStates` (Postgres) supplies the active suppressed ids. A new
`finding.OpenCountsByCheck(ctx, checkIDs, suppressedIDs)` returns, per check, `open` and
`excepted` (`uint64`, downcast explicitly) over the same CTE, with the suppressed ids bound
as one `Array(String)` parameter (`has(?, id)`). `OpenResourcesByCheck` takes the same
argument, so the CSV's `failing_resources` counts only non-excepted resources. If
suppressions cannot be read, the result is an error and never "nothing suppressed": a
`suppression_known=false` estate cannot be shown as all failing or all excepted.

**Not-assessed reason.** Each control's status carries `failing_checks`, `excepted_checks`,
`unevaluated_checks` (each with `why`: `no_assets`, `missing_evidence` or `unknown_check`),
`out_of_scope_checks`, `open_findings`, `excepted_findings` and `worst_band`. The UI shows
these as plain sentences, for example "2 of 3 checks have no evidence: no S3 bucket carries
`public_access_block`".

### 2. One snapshot, cached (`compliance/snapshot.go`)

`Compute`, `Framework`, `Frameworks` and `ExportFramework` all read one `estateSnapshot`:
open and excepted counts, inventory samples for the union of control checks and catalog
checks, connector scope, and `computed_at`. It reuses the pattern of
`finding/summary_snapshot.go:14-36` (singleflight, a fresh window, a max-stale window
after which the request fails). **Fresh for 60 s, never served older than 5 min, and
errors are never cached.** The cache key includes a suppression fingerprint
(`count(*)`, `max(greatest(suppressed_at, last_reviewed_at))`, read from
`finding_suppressions`), so a suppress, unsuppress or rule change takes effect on the next
read. Only an expiry that passes waits up to 60 s. Responses gain `computed_at`.

Precomputing after each enrich sweep was rejected. It needs a stored table or a cross-pod
handoff (the worker enriches and the serve pod answers), ADR 093 chose a live result, and
enrichment runs every 30 minutes, so results would be up to 30 minutes old. A 60 s cache
collapses N viewers into one read with the same freshness the summary already accepts.

### 3. Drill-down: exact findings (`finding`)

`GET /api/findings` gains `check_ids` (comma-separated exact ids, at most 256, and a 400
when there are more) and `live_only=true`, which applies `notVerifiedDead` so that the list
excludes what compliance excludes. `Filter.CheckIDIn` uses `db.CHIn` for both the match and
`feScope` (`repo.go:346,376`). A control drill-down is
`/investigate/findings?view=all&grouped=false&check_ids=…&live_only=true&control=<id>`. The
`control` value only labels a removable chip. The guard: the drill-down's rows with
`!is_suppressed` equal the control's `open_findings`.

### 4. Actions

- **On findings (unchanged endpoints):** suppress, unsuppress, review, resolve, and bulk
  suppress from the drill-down list. A new **"Select all N in this control"** pages the
  filtered ids, up to 1000, into the existing `POST /api/suppressions/bulk`. Bulk suppress
  and bulk unsuppress gain a server cap of 1000 ids (a 400 above it).
- **Control exception = suppression rule** (`suppress` domain):
  - Table `suppression_rules` (goose): `id`, `kind` (`not_applicable` | `accepted_risk`),
    `check_ids text[]` (non-empty), `accounts text[]`, `environment` (one of
    `prod|staging|dev`, or empty), `reason`, `created_by`, `created_at`, `expires_at`
    (required, ≤ `MaxExpiry`), `revoked_at`, `revoked_by`. `finding_suppressions` gains
    `rule_id` (nullable, indexed).
  - The rule writes **ordinary suppressions**: a River job `suppress_rule_apply` is enqueued
    with `river.InsertTx` in the rule's transaction, and a periodic sweep (15 min,
    idempotent) applies every active rule to new matches. Matching uses `Filter{CheckIDIn,
    ResourceAccountIn, Environment}`. An unknown account or environment never matches. A
    row's reason is `[accepted risk] <reason> (rule <id>)` and its expiry is the rule's.
    Every downstream consumer (enrich band, list flag, findingctx, expiry notices,
    carry-forward) works unchanged.
  - **The rule never overwrites a manual suppression** (`ON CONFLICT DO NOTHING`). It
    **skips findings the FindingGate says need a person**, for example KEV or must-fix
    findings. Those stay failing and are listed on the rule as "not covered".
  - Revoke marks the rule and deletes only rows carrying its `rule_id`, in one transaction.
    A manual unsuppress of a rule-owned row returns 409 ("covered by rule X; revoke or
    narrow the rule"), because the sweep would otherwise bring it back.
  - Routes: `POST /api/suppressions/rules`, `GET /api/suppressions/rules`,
    `DELETE /api/suppressions/rules/{id}`, `POST /api/suppressions/rules/{id}/review`. Writes
    use `auth.RequireRole(auth.RoleAdmin)`. **An API key is refused** with 403, audited as
    `suppress.refused`. Audit actions are `suppress.rule_create`, `suppress.rule_revoke` and
    `suppress.rule_review`, and each materialized row is `suppress.suppress` with `rule_id`
    in its details.
  - **Scope is checks, not the control.** A check that evidences several controls or
    requirements is excepted for all of them. The dialog lists every control and requirement
    the rule affects, and how many findings it covers now, before the admin confirms.
- **Clean vs unknown.** `excepted` is shown as "Excepted" or "Not applicable", never as
  passing. A control whose suppression lookup failed shows the error. An expired rule's rows
  expire, so its findings fail again (today's `ExceptionExpired` badge). No cloud state
  changes, so ADR 087 is untouched.

### 5. UX inside Findings

- Tabs: Must fix · Start here · All · **Compliance** (`?view=compliance`). A toggle switches
  between *By control* and *By framework* (`&by=control|framework`, plus `&framework=<id>`
  and `&state=`). All state lives in the URL, as today.
- A row shows the state pill, id and title, open and excepted counts, worst band, a
  framework strip, and its active exceptions with expiry. Expanding it shows the reason
  sentences, the checks, "View N findings" (§3), and, for admins, "Add exception…" and
  "Select all and suppress…".
- *By framework* is the moved `ComplianceRequirements` view. A requirement links to the
  findings of its `failing_checks ∪ excepted_checks`. **Export CSV** stays in its header
  (analyst and above, the same endpoint).
- **Home:** the H1 "Security posture" becomes "Overview". The tile shows
  `${passing} of ${total} controls passing`, with sub-text `${failing} failing ·
  ${excepted} excepted`. "All controls passing" appears only when every control passes.
  The accent is amber for failing > 0, neutral for partial or not assessed, and emerald only
  when everything passes. The tile links to `?view=compliance&state=failing`.
- **Naming:** the Posture nav tab is removed. The Findings source label "Posture checks"
  becomes **"Configuration checks"**, and the URL value stays `cspm`. "Posture" remains the
  internal and docs term for node, IaC and DSPM posture.

### 6. API and MCP contract (additive, no version bump)

- `GET /api/compliance` and `/frameworks*` add `computed_at`, `excepted` counts, the state
  value `excepted`, and the §1 per-control fields. CSV columns are appended at the end:
  `excepted_checks`, `exceptions` (rule id, kind, expiry). Existing columns keep their
  positions.
- `openapi/domains/compliance.yaml`, `finding.yaml` (`check_ids`, `live_only`) and
  `suppress.yaml` (rules) are updated in the same commits. CHANGELOG notes the new enum value.
- MCP `get_compliance` and chat return the same payload. The description changes to
  "Control coverage: failing, excepted, partial, not assessed, passing. Suppressed findings
  count as excepted, never passing." There is no MCP tool for rules.

### 7. Migration and removal

- Router: `/compliance` redirects to `/investigate/findings?view=compliance`, mapping the
  old `framework`, `failing` and `q` params. `AppShell` drops the tab and its `c` shortcut.
- Removed: the `Compliance.tsx` page shell, its duplicate `ClusterCard`, `findingsSearch`'s
  `q` drill-down and Home's `total − passing`. `ComplianceRequirements` moves under
  `routes/findings/`.
- Docs in the same PR: `docs/examples.md:355-361` (screenshots and wording), the compliance
  paragraph in `docs/capabilities.md`, a README check, and the Settings Suppressions page
  listing rules.

## Alternatives considered

- **Exceptions stored only in compliance:** rejected. The control would read excepted while
  its findings stayed in Must fix, which is the same divergence as today, reversed.
- **Matching rules at read time** instead of writing rows: every suppression consumer
  (enrich, list, findingctx, agent gate, notices) would need a second path. Writing rows
  reuses all of them, and revoking is one indexed delete.
- **Letting band gate the state:** an auditor's control does not pass because a score is low.
- **Keeping a separate tab and just fixing counts:** it still leaves no place to act.

## Testing

- `compliance`: a table test of control and requirement precedence, including
  `TestExceptedIsNeverPassing`. A suppression-read error propagates. Snapshot: N concurrent
  calls cause one load, errors are not cached, a fingerprint change refreshes, and a
  snapshot older than 5 min is withheld.
- `finding` integration: `TestControlDrillDownMatchesCount` (the list with `check_ids` and
  `live_only`, minus suppressed rows, equals `OpenCountsByCheck.open`), a cost test with a
  50 000-id suppressed array, and the `check_ids` cap.
- `suppress`: a rule needs a reason, an expiry and check ids. An API key gets 403 and an
  audit row. Apply runs twice idempotently, skips gated findings, and never overwrites a
  manual suppression. Revoke removes only its own rows. Unsuppressing a rule row returns
  409. `TestEveryWriteRouteIsGatedOrExempt` covers the new routes.
- Frontend: the Home tile uses `failing`, the `/compliance` redirect, the Compliance view's
  states and drill-down URL, the exception dialog lists affected controls, and select-all
  stops at the cap.
- The integration server test validates every changed response against OpenAPI. MCP and
  chat include `excepted`.

## Rollout

The work is three PRs, and each is revertible alone:

1. The snapshot and state definition, the Home fix, and `check_ids` / `live_only`.
2. Suppression rules (migration, apply job, routes).
3. The UI move, redirect, renames and docs.

With no rules and no suppressions on mapped checks, PR 1 changes no states. Rolling back
PR 2 leaves its rows as ordinary suppressions that expire on their own.

## Open questions

1. Should `live_only` become the default on the Findings list? Today it shows findings on
   verified-dead ephemeral assets that compliance ignores.
2. The owner asked for an *optional* expiry. Suppressions require one (yearly re-review,
   `suppress/domain.go:43-45`). This spec keeps it required, with a 90-day default. Confirm.
3. Is excepting at the check level acceptable, given that it spreads to every control and
   requirement sharing the check? The alternative is a control-only exception, at the cost
   of the divergence above.
4. Withdraw ADR 019, or keep it as future work?
5. Should the `c` shortcut go, or open the Compliance view?
6. Should `docs/cspm-coverage.md` be renamed "Configuration check coverage" to match the
   filter?
7. Is a 50 000-id parameter ceiling enough, or should a large rule estate move the
   suppressed set into a ClickHouse-side table?
8. Should failing controls whose findings are all in the monitor band be marked "failing,
   low risk"?
