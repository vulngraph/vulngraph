# ADR 110 — Compliance is a view of Findings; control exceptions are suppression rules

**Status:** proposed (2026-12-23). Design: [spec](../specs/compliance-in-findings.md). On
acceptance this ADR supersedes in part [007](007-clouds-and-cis-scope.md) (the single
coverage view as its own page), [029](029-multi-framework-compliance.md) (the
control-exception workflow it deferred to 019) and [093](093-requirement-level-compliance-frameworks.md)
(the *failing* rule and the "live rollup costs two reads" note). It supersedes
[019](019-compliance-reporting-and-evidence.md), which was never built. 029 extends 019, so
029's mapping stands and only its pointer to 019 for exceptions changes. It amends
[087](087-no-autonomous-remediation.md): an admin's suppression rule is the human approval
for the suppressions written under it (Decision 3).

## Context

Compliance has its own top-level "Posture" tab, which shows a scoreboard and offers no
actions. A control fails when any mapped check has an open finding, and that definition
ignores suppression. No other count respects it either. A user suppression only skips
the alert and the decision, and the score, band and clusters are unchanged. So neither
the controls nor Home's top clusters show what an admin has already accepted. The drill-down is a
client-side text search. Home counts partial and not-assessed controls as failing. Every
reader (the page, Home, REST, MCP, chat) recomputes two heavy ClickHouse reads with no
cache. "Posture" names four different things in the UI.

## Decision

1. **Compliance is a tab of Findings** (*By control*, *By framework*). It has no page or nav
   entry of its own, and `/compliance` redirects there. A control's drill-down is the
   ordinary Findings list, filtered by exact `check_ids` and `live_only`, so every existing
   finding action applies there.
2. **One state definition, one snapshot.** A finding counts against a control only when it
   is open (the existing `openFindingsCTE` and liveness gate) and not under an active
   suppression. A control or requirement whose remaining open findings are all suppressed
   is **excepted**, a new state that is never counted as passing. Precedence is
   failing > excepted > not assessed / unknown > partial > passing. If suppressions cannot
   be read, the read returns an error and never treats the estate as clean. Score band and
   exposure do not change the state. The view, Home, REST, MCP `get_compliance` and chat
   all read one `estateSnapshot`, cached 60 s with singleflight, keyed on a suppression
   fingerprint and never served older than 5 min. Suppressed-open counts are read in
   chunks of ≤ 1000 ids per ClickHouse query and subtracted in Go. Home's top clusters
   drop checks whose open findings are all suppressed, so Home agrees with "excepted".
3. **A control exception is a suppression rule.** A rule (checks, plus an optional account
   list and environment, a kind `not_applicable` or `accepted_risk`, a reason, and an
   expiry of at most one year) writes ordinary per-finding suppressions that carry its
   `rule_id`. A job enqueued in the rule's transaction writes them, and a periodic sweep
   picks up new matches. Rules are admin-only and session-only (`RequireSession`: an API
   key gets 403, audited as `auth.api_key_refused`). Every change is audited. A rule never
   overwrites a live manual suppression. It skips alert-only findings and findings the
   agent gate says a person must judge, and the worker fails closed without that gate. Each
   sweep drops the rule's rows on findings that have since become gated. Carry-forward
   keeps `rule_id`. Revoking a rule (under a row lock shared with apply) deletes only that
   rule's rows. Its scope is checks, so it excepts those checks for every control and
   requirement they evidence, and the UI says so before the admin confirms.

   **Amendment to ADR 087.** Suppression is a state-changing proposal kind. The rule is
   the explicit human yes. A signed-in admin approves a bounded scope with a reason and an
   expiry of at most a year, and the approval is audited and revocable. The sweep carries
   it out inside that scope and nothing more. No agent or API key can create, widen or
   renew a rule, and no cloud state changes.
4. **API stability.** `/api/compliance*`, the CSV export and MCP `get_compliance` keep
   their paths and fields. The changes are additive: `excepted`, `computed_at`,
   per-control reason fields, and CSV columns appended at the end.
5. **Naming.** "Posture" is dropped as a nav label, Home's H1 becomes "Overview", and the
   Findings source filter becomes "Configuration checks" (the value stays `cspm`).

## Consequences

- Suppressing a finding now changes compliance. An admin can silence a control by
  suppressing its findings. That is the point, and it is why the result reads "excepted"
  with a reason, an actor and an expiry, never "passing".
- Excepting at the check level is coarser than excepting a control. The alternative, an
  exception that lives only in compliance, would bring back the disagreement this ADR
  removes.
- A finding that matches a rule fails until the next sweep. That is the safe direction.
- There are still no frozen reports or trends. A future need for attestations gets a new
  spec rather than reviving 019 as written.
