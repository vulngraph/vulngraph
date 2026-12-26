# ADR 114 — Correctness reports and truth cases: "this answer is wrong", pinned and re-checked

**Status:** accepted (2026-12-26) · within ADR 087 (no autonomous remediation), alongside ADR 104 and ADR 107

## Context

Most people reach Vulngraph through an MCP agent. They ask it to check an answer live ("is this
right?") and they tell it when an answer is wrong ("this finding is wrong, the load balancer has
DNS pointing at it"). There was nowhere to put that. A bug found that way was fixed, but nothing
checked the answer again after the deploy, so the same wrong answer could come back unnoticed.

A report of a wrong answer names real account ids, hostnames and resource names. It cannot go to
a public tracker. It belongs to the instance it was made on.

## Decision

A new domain, `internal/app/correctness`, holds two things in the instance's own Postgres:

- **Correctness reports.** A report names a subject (a finding, an asset, or an edge between two
  assets), the claim Vulngraph makes about it, the truth the reporter expects, and evidence (text
  and up to 10 links). It records who reported it (a person on a session, or an agent credential)
  and moves through a lifecycle.
- **Truth cases.** A confirmed report is pinned as a truth case: a probe, a field, a predicate and
  an expected value. The probe is re-run after each deploy and every 30 minutes, so a fixed answer
  that goes wrong again is seen as a regression.

### Why a new domain, not an agentwork kind

`agentwork` is the queue of remediation: proposals, approvals, reviews and their execution, all
gated by ADR 087 and carried to the executor. A correctness report is not remediation. It changes
nothing in the cloud and nothing in Vulngraph's judgment. Its lifecycle (a truth that is pinned and
re-checked forever) is unlike a work item's (claimed, done, expired in a week) or a proposal's
(approved, executed). Folding it in would add a fourth kind with its own states to a 4,000-line
package whose every state is about a change. So the new domain stays small and links to
`agentwork` in one place only: a report moved to `fix_proposed` names the `code_fix` proposal
(ADR 107) that fixes it, read through `agentwork.Service.Get`. The code fix itself still waits for a
person's yes there.

### Lifecycle

```
reported → verifying → confirmed → fix_proposed → fixed_pending_deploy → passing
                  ↘        ↓  ↑                                            |
                   refuted     └──────── a passing case fails (regressed) ─┘
```

- **Manual moves** (an admin, `update_correctness_report`): `reported → verifying | confirmed |
  refuted`, `verifying → confirmed | refuted`, `confirmed → fix_proposed | fixed_pending_deploy |
  refuted`, `fix_proposed → fixed_pending_deploy | confirmed`, `fixed_pending_deploy → confirmed`,
  `refuted → verifying`. `fix_proposed` needs the id of an existing `code_fix` proposal.
- **Moves the truth case makes**: a pass moves a `confirmed`, `fix_proposed` or
  `fixed_pending_deploy` report to `passing`; a fail on a case that was passing marks the case
  `regressed` and moves its report back to `confirmed`, counting the regression. Nobody sets
  `passing` by hand: only an observed pass earns it.
- A truth case's own state is `pending` (never passed yet: the bug is usually still there when it
  is pinned), `passing`, or `regressed`. Each run keeps its result (`pass`, `fail` or `unknown`)
  and what it observed; the last 20 runs are kept as history.

One report has at most one truth case: the expected answer of the report. A report that needs two
checks is two reports.

### Probes

A probe is a named, typed read from a fixed allowlist (`correctness.probes`), run against the
instance's own read services — the same ones the finding page, the asset page and the MCP tools
answer from — never raw SQL. Adding a probe is one table entry: its subject kind, its fields (or an
open field path), and its read.

| Probe | Subject | Fields | Reads |
| --- | --- | --- | --- |
| `finding_context` | finding | any field path into the finding context | `findingctx.Service.Context`, in the shape of `GET /api/findings/{id}` |
| `finding_dependents` | finding | `dependents`, `dependents_known`, `dependents_lower_bound` | the same finding context's `impact` |
| `asset_exposure_tier` | asset | `exposure_tier` | `asset.Service.ExposureAssess` |
| `asset_blast_radius` | asset | `blast_radius`, `blast_radius_known`, `blast_radius_lower_bound`, `blast_radius_truncated` | `asset.Service.BlastRadius` at the seed's depth |
| `belief_claim` | finding | `present`, `claim`, `severity`, `status`, `confidence`, `provenance` | `belief.Service.Get` |
| `asset_present` | asset | `present` | `asset.Service.GetInventory` (inventory reads, deletion-aware) |
| `edge_present` | edge (`src_id\|edge_type\|dst_id`) | `present` | `asset.Service.EdgesOut` (fresh edges only) |

Predicates: `equals`, `not_equals`, `is_unknown`, `at_least` (numbers), `contains` (a substring, or
an element of a list).

**Unknown is never a pass (CLAUDE.md, degraded input).** An observation is one of three things,
kept apart (`correctness.Observation`):

- **a value** Vulngraph reports;
- **not measured**, where Vulngraph itself says it does not know: a sibling `<field>_known: false`,
  an enclosing `known: false`, or a `null` the probe emits (the exposure tier `unknown`). Only
  `is_unknown` passes on it; every other predicate is `unknown`, so `not_equals 0` on an
  unmeasured blast radius is never a pass;
- **absent**: the path names nothing in what the probe read (a typo, a renamed key, a value the
  response omits when it is zero). That is no observation at all, and every predicate is `unknown`
  on it, `is_unknown` included. Pinning reads the probe once and refuses a path the read does not
  carry, or a read that fails.

A read that fails, or a source not wired in the process, is `unknown` whatever the predicate.
`equals` and `not_equals` judge only a scalar of the expected JSON type, and are `unknown` on an
object, a list, another type, or a count that is only a lower bound (a sibling `<field>_lower_bound`
or `<field>_truncated`); on a floor, `at_least` passes when the floor reaches the minimum and is
`unknown` otherwise.

`edge_present` reads `false` only for an observed absence. An asset's `last_seen` is no proof:
collectors stamp it even when that sweep's edge read failed (an Okta group-members read that makes
the sync partial, GitHub, ECS or S3 edge reads), and after the 48-hour window `EdgeFreshnessCond`
hides the edge. So each endpoint must map to exactly one enabled connector, and that connector's
latest sync must have completed in full within the window: `sync_status` ok with no note,
`partial_streak` 0 (reset only by a non-partial completion), `last_success_at` within the window and
no attempt after it. Only an AWS asset maps to a connector today, by its account and the connector's
configured account; an asset of any other provider, an account no connector or two connectors read,
and a missing connector record all leave the absence unobserved, so `edge_present` proves presence
only there. A full correlation sweep must also be current. The edge type must be one
`graphschema.EdgeTypes` registers, checked at pin time.

An `unknown` run moves no state. A passing case whose last 3 runs were `unknown` reads `stale`,
with the time of its last pass, so a pass nothing observes any more is not shown as current.

### Who can do what

| Action | Who | Surface |
| --- | --- | --- |
| Report a wrong answer | any signed-in role (viewer and up), person or agent; rate-limited per user (6 a minute, burst 10); at most 50 open reports per reporter and 5,000 in all | `report_incorrect`, `POST /api/correctness/reports` |
| Read reports and truth cases | any signed-in role | `list_correctness_reports`, `get_correctness_report`, `list_truth_cases`, the GET routes |
| Move a report through its lifecycle | admin (the tool and the service check the role themselves) | `update_correctness_report`, `POST /api/correctness/reports/{id}/status` |
| Pin a confirmed report as a truth case | admin (the tool and the service check the role themselves); at most 1,000 truth cases | `pin_truth_case`, `POST /api/correctness/reports/{id}/truth-case` |
| Unpin a truth case | admin (the tool and the service check the role themselves); the report keeps its status | `unpin_truth_case`, `DELETE /api/correctness/truth-cases/{id}` |
| Re-check truth cases now | any signed-in role; each case costs one token of a per-user budget (2 a minute, burst 4), at most 10 cases a call, and a server's requests share 4 probe slots | `recheck_truth_cases`, `POST /api/correctness/truth-cases/recheck` |

Free text (claim, expected, evidence, a move's note) refuses invisible formatting characters
(Unicode Cf: bidi overrides, zero-width marks), which change how it reads to the person verifying it.

`recheck_truth_cases` is read-only: it runs the probes and returns pass, fail or unknown per case,
and records nothing. Only the scheduled re-check records results and moves states, so what a
person sees on a case is always the job's last run, and a burst of manual rechecks cannot rewrite
history.

An account-limited credential cannot call any of these tools: a report names resources in any
account, so none of them honours an account limit (`accountScopedTools`), and the service refuses
such a credential itself.

### The re-check job

`truth_case_recheck` is a periodic singleton on its own `truths` lane (ADR 002: a lane is a
pod-affinity lane, and a run that can take most of its interval gets its own so it cannot starve
the claim recheck and code-fix tracking on `claims`), with one worker (`truthsWorkers = 1`) and one
attempt: recording a run is idempotent, and the next tick is the retry. It runs every 30 minutes.

After a deploy: a boot whose binary version no run has recorded enqueues an after-deploy run. That
run snoozes until a full correlation sweep has completed since the process started (for at most two
hours), so it reads what the new code produced, not a fixed delay. Only a complete run (none
skipped) after such a sweep records the version, so a periodic run before the boot correlate never
counts as the after-deploy check. A lost enqueue is retried on the next boot, and the first
complete periodic run after the sweep records the version anyway (ADR 002). The job is unique by
its args too, so a snoozed after-deploy run does not keep the periodic runs from being queued.

Periodic runs between boot and the first post-deploy sweep still run and record: what they observe
is the state the previous code wrote, before the new code's correlation. Such a result is recorded
like any other (it can pass, fail or regress a case), and the first run after the sweep records
what the new code produced; only that run counts as the after-deploy check.

A run starts probes for at most 20 minutes, four at a time, each under its own 30-second timeout,
within a 25-minute job timeout, and records each result as it completes, so a run cut short keeps
what it read. Cases the budget leaves are skipped, keep their last result, and are counted. Each
subject is read once per run (a per-run cache of the finding context, inventory reads, blast walks
and connector records; a read its caller's context cut off is not kept, and the next case reads
again), so cases on one subject cost one read; the dependents and blast probes have no cheaper
service read than the ones the pages use, and the cache is what bounds them. It logs one summary
line (counts, and at most 10 regressed case ids), and sets `graph_truth_cases{result="pass|fail|unknown"}`
after a complete run. A rise in `fail` after a deploy is a regression; a rise in `unknown` is a read
path that stopped working, not a clean bill.

The worker builds its own finding-context read over the same services serve uses
(`newFindingReadService`, the ClickHouse blast walk serve's finding page reads), so a probe sees
the numbers a person sees.

### Privacy

Reports, evidence, links and truth-case observations live only in the instance's Postgres
(`correctness_reports`, `truth_cases`, `truth_case_recheck_state`). Nothing here is sent to an LLM
provider, a telemetry endpoint or a tracker; links are stored as text and never fetched. The job's
log line carries counts and case ids, never claims, evidence or observed values. Exporting a report
to a public tracker is a person's deliberate act outside Vulngraph, after they have removed what
identifies the estate.

### What this changes, and what it does not (ADR 087)

Nothing in this domain changes a score, a finding, a suppression, a belief or a cloud resource, and
nothing runs an action. A report is not a verdict: it never reaches `belief` or the adjudicator, and
a confirmed report does not re-score anything. A truth case only observes. The only link to change
is the `code_fix` proposal a report can name, and that proposal still needs a person's yes.

## Consequences

- An agent can file "this is wrong" in the conversation where it was found, and a person sees one
  queue of them.
- A fixed bug becomes a test that runs against the live instance, after every deploy, with no CI
  access to customer data.
- Truth cases are bounded (1,000) and probes are fixed, so a re-check cannot become an arbitrary
  query runner. A probe that needs a new read is a code change, reviewed like any other.
- Not in this ADR: the UI's "This is wrong" button and page, and a scheduled external agent that
  verifies reports and proposes fixes. Both build on these routes and tools.
