# ADR 103 — Critical runtime events can raise alerts, and nothing more

**Status:** accepted (2026-12-11) · supersedes in part ADR 099 ("events are context, never
evidence")

## Context

ADR 099 kept runtime sensor events as context only: they are shown beside a workload, and no
package that scores, decides or suppresses may import the runtime events domain. Operators asked
for one more thing. When Falco reports a critical event on a production workload, they want it to
reach the same Slack channel or webhook as a new critical finding, without building a second
alerting path next to Vulngraph.

The threat that shaped ADR 099 still holds. Events arrive over HTTP with a `runtime_events` API
key that sits in a forwarder's configuration (Falcosidekick, Fluent Bit, an EventBridge
connection). If that key is stolen, the holder can send any event text, rule name, severity, pod
and namespace for any cluster the deployment knows. If an event could move a score, an attacker
could hide a real exposure under invented noise, or push a chosen workload to the top of the
queue. If it could suppress or remediate, the attacker could switch protections off.

## Decision

**Opt-in: `RUNTIME_EVENT_FINDINGS=off|critical`, default `off`** (Helm `config.runtimeEventFindings`).
Any other value stops serve at startup. With `critical`, an event becomes an alert-only finding
when all of these hold:

- it came through `POST /api/runtime-events/{cluster}` with a `runtime_events` key whose owner is
  still an admin, within the existing rate limits (600 requests and 600 stored events a minute
  per key);
- it attached to an asset by the exact-id rules of ADR 099. An unmatched event raises nothing;
- it is critical. For Falco that means priority `emergency`, `alert` or `critical`. Sysdig
  Secure's severity scale tops out at High (0 to 3 in its Event Forwarding payload), which is
  stored as `error`, so a Sysdig event never raises one. Tetragon has no severity field, so a TracingPolicy states one through a tag:
  `critical`, `severity:critical` or `severity=critical`. GuardDuty events delivered through
  EventBridge never raise one, because the AWS connector already imports GuardDuty findings.
  A Vulngraph drift sample states no severity and never raises one;
- it is recent: observed no more than 15 minutes before it was received. An older event is
  stored and raises nothing, so a replayed backlog cannot raise an alert for each past hour;
- no person has a confirmed, unexpired expected mark for that rule on that asset. A suggested
  mark does not count, and neither does a lapsed one. If the marks cannot be read, the event is
  promoted, because a missing alert is worse than an extra one.

**One finding per asset, sensor, rule and UTC hour of receipt** (the server's clock, not the
sensor's timestamp, which the key holder chooses). The finding id is
`rt-` + a hash of those four values. An id that is already stored raises no second alert. The
finding has source `runtime_sensor`, type `runtime_alert` (not `threat`, which the threat band
floors read) and severity `critical`. Its metadata records the key id, the sensor, the rule, the
cluster, the pod, container, image, node and binary, and when the event happened. It is sent to
the alert channels that route the new `runtime_alert` event type, by a `runtime_alert` River job
the ingest enqueues after storing the finding, not inside the ingest request. The job records each
alert it sent in Postgres (`runtime_alert_deliveries`), so a second run sends nothing, and fails
(and is retried) while every accepting channel fails. One accepting channel that delivered it counts as sent: a retry to reach a failed channel would page every channel that already has it again, and the failed one shows the failure on its own status. The record is written even if the job's context ended during a slow send. ClickHouse cannot join the enqueue's
transaction, so the `runtime_alert_sweep` job re-enqueues, every five minutes, any open alert-only
finding from the last 24 hours with no delivery record (`TestAlertDelivery_*`,
`TestRuntimeAlertWorker_RetriesAFailedDelivery`). It carries no score, so a
channel with a `min_score` above 0 never receives it. It names no owner or environment, so it
reaches only channels with no owner or environment scope.

**Alert-only: each consumer refuses it at its own chokepoint** (`finding.AlertOnly`, or the SQL
filter `finding.NotAlertOnlyCond`):

| Path | Guard | Test |
|---|---|---|
| Enrichment and scoring | `enrich.Service.Enrich` and `EnrichBatch` return `ErrAlertOnly`; the enrich, batch and sweep-check workers skip it; `enqueueEnrich` drops it | `TestEnrich_RefusesAlertOnly`, `TestEnrichWorker_SkipsAlertOnly` |
| Asset risk and prioritisation | the base-risk, signal, per-resource risk, riskiest-resource and cost-at-risk reads, the unenriched backlog, the re-enrich and enrichment sweeps, peers and clusters exclude the source | `TestFindingsReadersExcludeAlertOnly` |
| Compliance and coverage | the check id is `runtime_sensor:` + the rule, never the bare rule name, so a rule named like a real check cannot match it; the open-finding reads behind compliance, the compliance export, check quality and the coverage report exclude the source as well | `TestPromotion_RuleNameIsNeverACheckID`, `TestFindingsReadersExcludeAlertOnly` |
| Belief | the adjudicate worker skips it before it becomes a candidate | `TestAdjudicateWorker_SkipsAlertOnly` |
| Suppression | `SuppressUntil`, `SuppressMany` and `Review` return `ErrAlertOnly` (400), and `CarryForward` never carries one | `TestSuppress_RefusesAlertOnly` |
| Remediation | `respond.Service.Decide` returns `ErrAlertOnly`; the respond worker cancels the job | `TestDecide_RefusesAlertOnly`, `TestRespondWorker_CancelsAlertOnly` |

**The one reviewed exception in the trust guard.** The trust guard in `internal/app/note` still
forbids the scoring, deciding and suppressing packages from importing the runtime events domain,
and nothing in this ADR loosens that. It adds one rule: `internal/app/runtimeevent/promote.go` is
the only file that may build a finding with source `runtime_sensor`, and that file may not import
any of those packages (`TestOnlyThePromotionPathWritesAlertOnlyFindings`). The guard still checks
code, not data, so the exclusions above are what keep the finding's text out of a score.
`TestFindingsReadersExcludeAlertOnly` finds every query that reads the findings table, anywhere
under `internal/`, and fails unless it applies `finding.NotAlertOnlyCond` or is listed as an
exemption with the reason runtime alerts belong in its result (the finding list, the detail page,
the write path's reads by id). A new findings read has to make that choice. It rebuilds each query
string from its literals and identifiers, catches `FROM` and `JOIN` reads (bare, quoted or
database-qualified), comma joins and table names concatenated in at run time, and accepts the
condition only inside the same query, in the read's own parenthesised scope or an enclosing one: a
condition in a sibling subquery, a comment or a stray reference elsewhere does not count
(`TestAlertOnlyScanProbes`).

## The stolen key, and what limits it

A stolen `runtime_events` key can now cause pages, which it could not do before. These limits
apply:

- **Off by default.** An operator turns it on knowingly, and the chart test
  `TestChartRuntimeEventFindingsOffByDefault` keeps the default off.
- **Rate limits.** The existing per-key budgets apply. On top of them, promotion has its own
  per-key budget of 30 alerts at once, then one a minute. Each (asset, sensor, rule) raises at most
  one alert an hour. Invented rule names cannot get around the per-key budget. These budgets are
  in-memory token buckets in each serve process (`auth.KeyedLimiter`), best effort: with N serve
  replicas a key can raise up to N times as many, a restart refills them, and a forwarder spread
  across replicas is charged on each separately. The one-an-hour bound per (asset, sensor, rule) is
  not per process: it is the finding id, so it holds across replicas. A deployment that needs an
  exact per-key bound enforces it at the ingress.
- **Provenance.** Every finding and every alert names the key that sent the event. Every
  promotion writes a `runtime_events.promoted` audit row with the key id, the asset and the sensor.
  The budget above bounds how many rows that is.
- **Alert-only.** A forged event can wake someone up. It cannot lower or raise a score, reorder
  the queue, form a belief, suppress a finding or propose a change.
- **Revocation.** Deleting the key, or demoting its owner from admin, stops it at once
  (ADR 099).

## Consequences

- An alert-only finding stays open until an admin resolves it (`POST /api/findings/{id}/resolve`);
  no sweep closes it, and the findings TTL drops it after a year. A person who wants a rule to
  stop alerting marks it expected on the workload.
- Finding lists and the finding detail include these findings, because people need to see them.
  They have no score, so they sort below every scored finding. The overview summary and an asset's
  alert context count them apart, as `runtime_alerts`, never in the open-finding total or the
  critical count.
- Alerts are deduplicated twice: promotion skips an id already stored, and the job is unique by
  finding id and checks the delivery record. Two serve replicas that take the same event in the
  same hour may both write the finding (the same row), but the alert goes out once.
- The rest of ADR 099 stands: events and drift samples are still context, and runtime evidence in
  scoring is still a separate decision that would need its own ADR.
