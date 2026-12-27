# Worker capacity and backpressure

The worker shares admission across sync, enrichment, correlation, bulk feed
refreshes and native graph work. Queue worker counts are ceilings, not independent
permission for every queue to allocate a large working set simultaneously.
This extends the queue ownership model in
[ADR 002](adr/002-river-not-temporal.md#amendment-2026-11-29-shared-worker-admission);
River remains the durable queue.

Admission happens before a sync calls its collector. Each execution keeps a live
place while waiting for a slot within its caller's context, without allocating a
collector Result.

Graph, correlation and bulk feed phases are "heavy"; everything else is "light".
At most one heavy phase runs at a time. Whether it runs beside light work depends
on memory, not on a fixed rule:

- Each heavy class has a reservation: the largest of its configured default, what
  it has measurably added while building a graph, and (for the graph) the size of
  the graph now being served. The graph's default is `GRAPH_MEMORY_MB`;
  correlation and bulk refreshes default to 512 MiB. The measured figure only
  rises while the process runs, and phases that build nothing (a signal refresh,
  or a rebuild skipped because nothing changed) do not record one.
- Headroom is the memory left below the 80% pause mark, counting a running heavy
  phase at its reservation until measured usage passes it, counting light work
  admitted since the last reading at a small allowance (64 MiB each; 16 MiB for
  a decision, which holds a finding, its context and one model reply), and
  counting the results that running syncs are expected to hold in full. Once a
  sync has allocated them they are counted twice, which errs towards waiting.
- A heavy phase starts beside light work when headroom covers its reservation plus
  one allowance. A light job starts beside a running heavy phase when headroom
  covers one allowance. While a heavy phase waits for another heavy phase, light
  work is not held up.
- When headroom does not cover a heavy phase, the old rule applies: the worker
  stops admitting later light arrivals, lets the earlier cohort finish, and runs
  the heavy phase alone. While a heavy phase waits this way, a later light job
  starts only if it leaves room for that phase. Earlier light waiters still run
  first and a heavy phase never overtakes them, so neither side is starved.
- A graph build that started beside light work can still find, when it checks the
  size of the replacement graph, that it does not fit. It then stops admitting
  light work and waits for what is running to finish, without failing, spending a
  retry or reporting `capacity_blocked`, and checks again. The wait lasts at most
  five minutes, and ends five minutes before the build's own deadline so the build
  keeps time to run. If light work is still running then, the build goes back to
  the queue without spending a retry and light work resumes. The worker remembers
  how much that build needed, so its next admission does not start beside the same
  light work: it waits at admission, where no new light work is admitted, until
  enough memory is free or it runs alone. A build that then passes its check
  clears the memory of that loss. Only a build that is alone and still lacks headroom is
  refused. If memory reaches the 90% cancel mark while a build runs beside light
  work, the light work is cancelled first and the build is spared for that one
  sample. If pressure persists at the next sample the build is cancelled too, even
  when a cancelled light job has not returned yet.
- Without a fresh memory reading, or without a finite memory limit, headroom is
  unknown and is never treated as plenty: nothing new is admitted on a missing or
  stale reading, and without a limit heavy phases keep running alone.

A job waiting for its turn waits in the worker, not in the queue. It goes back to
the queue only for the memory, telemetry and deadline reasons below.

Resource changes and cancellation wake waiters. Memory/telemetry refusals use
River snoozes in Postgres without consuming failed attempts. Restarting the worker
does not acknowledge or discard those jobs. Real provider, database and program
errors still follow their normal failure policy.

## What the controller does

| Condition | Behavior |
| --- | --- |
| A graph, correlation or bulk phase is waiting and memory headroom covers it | Start it beside running light work. Report `ready`; nothing is limited. |
| A graph, correlation or bulk phase is waiting and headroom is short | Admit only its finite cohort of earlier light waiters within the class limits, drain admitted work, then run the heavy phase alone. Later light work starts only if it leaves room for that phase. Report `throttled` with the memory reason. |
| A heavy phase waits for another heavy phase, or for earlier work | Wait in the worker. Report `ready` with a reason that work is waiting its turn: memory is not limiting, and CPU is not limiting when its utilization was measured, or is "not measured" when it was not (no cgroup CPU quota, or no second sample yet). The `busy` reason states CPU the same way. |
| Container memory reaches 80% of its limit | Stop new managed work. Resume below 70% to avoid oscillation. |
| Container memory reaches 90% | Also request cancellation of admitted work. Keep its admission slot until the actual operation returns. |
| Connector syncs whose last results together exceed 25% of the memory limit | Admit only as many as fit; the rest wait for a running sync to release its result. A connector never synced by this process counts as zero until its collector returns. One sync is always admitted when no other holds a claim. |
| Sustained CPU utilization reaches 90% of quota | Reduce light-job concurrency, down to one per class. Recover gradually when utilization falls below 70%. |
| Native graph replacement lacks estimated headroom | Postpone replacement, retain the last published graph, and report `capacity_blocked`. Let other work progress between graph retry probes. |
| Memory pressure remains after every admitted operation returns | Attempt to collect unused Go heap and return idle Go pages to the OS, at most once per pressure episode, and no more than once per minute after an attempt that did not clear the pressure. Keep admission closed until that attempt returns. |
| Memory telemetry is missing or stale | Report `unknown` and defer new work; missing data is not free memory. |
| There is no finite container memory limit | Report `unmanaged`. Heavy-phase coordination still applies, but memory protection cannot be established. |

The initial light-job ceilings are up to four syncs and two enrichment-class jobs
per measured CPU, capped at the existing 20/10 worker limits. Decisions (`decide`)
are light work with their own slot count under the enrichment ceiling, so the many
enrichment-class kinds cannot keep them waiting; the respond queue runs one at a
time anyway. A re-score wave's batches (`reenrich_batch`, the `rescore` class) have
their own slot count the same way, so on a worker that consumes both the `enrich` and
`reenrich_bulk` lanes the wave never takes a change-driven enrichment slot (the `reenrich_bulk`
lane itself runs two at a time); the memory marks still apply to both. Decisions and wave
batches still wait for a heavy phase that is draining, so that phase's replacement fits. CPU tuning uses a
five-second observation window. The queues retain their configured maxima; the
controller admits fewer executions when needed. Missing CPU readings retain
conservative limits and report unavailable telemetry, not measured CPU pressure.
Jobs deferred to the queue for admission retry
after 15 seconds. A refused native replacement waits at least one minute before
another probe. A canceled or snoozed heavy job does not reserve an empty slot
while waiting for River to dispatch it again.

River starts ordinary worker execution timeouts after global admission
middleware. Admission waits remain cancelable by the outer job/shutdown
context. Graph admission is inside its worker and therefore shares the graph
job's ten-minute deadline. A deadline that expires before admission becomes a
snooze without spending an attempt; a timeout after work starts follows the
normal failure policy. Shutdown cancellation retains River's cancellation/retry
behavior. Live admission waits can occupy queue worker slots without loading
collector or graph inputs. An active callback that does not return can still
delay admission indefinitely; ticket order is not a maximum-latency guarantee.

These are conservative policies, not benchmark-derived minimum hardware sizes.
They trade freshness and throughput for less overlapping memory. Larger CPU
quotas allow higher light concurrency; larger memory limits provide more
headroom. More memory lets heavy phases run beside light work more of the time.
Reservations are estimates: work that holds more than it reserved is still
stopped by the pause and cancel marks, not by admission.

## Idle memory recovery

Pausing new allocations can leave unreachable Go objects and idle heap pages
resident until the runtime's next collection and scavenging cycles. When fresh,
finite memory telemetry still reports pressure and all admitted callbacks have
returned, the monitor requests synchronous Go memory reclamation. Cancellation
alone does not release a callback or make this condition true.

This leaves the configured Go memory limit, GC percentage and admission
thresholds unchanged. An unsuccessful attempt does not clear pressure or erase
a graph headroom refusal. Attempts are limited in frequency; their duration is
not bounded. The monitor and shutdown can wait for the synchronous call, and
unmanaged reads can overlap it. Stale resource observations still report unknown.
Live objects, native allocations and file cache are not promised to be released.

A structured completion log records duration and observed container usage before
and after the attempt. Those readings include concurrent process activity; their
difference is not a measurement of bytes freed solely by Go.

## What operators see

Home and Graph display the graph-owning worker's current constraint and guidance
from `GET /api/graph/status`. `throttled` means memory pressure, or a
concurrency limit tuned below its cap (CPU pressure, or no CPU telemetry), is
holding work back, and Home shows a banner for it. `busy` means every sync or
enrichment slot is in use at its configured cap and work waits its turn: nothing
is limiting it, so there is no banner. A worker whose jobs only wait for earlier
work reports `ready`. `waiting` counts the admissions waiting in the worker right
now (for a slot, a turn or headroom); `deferred` counts only those returned to the
queue. A serving graph can be capacity-blocked: its last
build time still matters. A ready graph is not a statement that all queued
observations, correlations or scores are current.

Worker metrics expose:

- `graph_worker_capacity_state{state}`: ready, busy, throttled, capacity_blocked,
  unknown or unmanaged.
- `graph_worker_capacity_bytes{measurement}`: total container limit, current
  charged usage and additional native headroom requested.
- `graph_worker_admission_concurrency{class}`: current sync/enrichment limits.
- `graph_worker_admission_deferred_total`: admissions returned to the queue for a
  later retry. Waiting in the worker for a slot or a turn is not counted, so a
  steady rate here means work really is being sent back.

Capacity changes also produce structured worker logs. Optional chart alerts warn
about sustained throttling, blocked replacement or unavailable telemetry. Use the
reason with queue age, completed work and data freshness: CPU saturation calls
for different action from insufficient RAM. Autoscaling infrastructure and
resource-limit changes remain operator decisions.

The chart uses a separate authenticated status service that reaches workers
before graph readiness. Graph queries retain their ready-only service. An
unreachable worker reports unknown capacity. An older worker can omit the field, which does
not mean spare capacity. Outside Helm, `GRAPH_HEALTH_URL` can select a status
address separately from `GRAPH_RPC_URL`; unset, both use the same address.
Without the graph engine, worker metrics/logs still report admission; the
graph-status UI is not a general status endpoint for every worker topology.

## Boundaries

This is admission and cooperative cancellation, **not a hard allocator limit or
a guarantee that every workload fits any container**. A single collector still
returns its assets and edges as one complete Result, and its findings too unless
it streams them (`collect.FindingStreamer`; today only the demo collector does);
decoding, rule context and graph builds may allocate between samples, and a synchronous
call cannot always stop immediately. Replacement preflight checks the candidate graph's
estimated size (the served graph's measured size scaled by the incoming asset and edge
rows; `GRAPH_MEMORY_MB` before any graph was built) and a container margin, not a proven
upper bound on its memory: the build's transient peak is not counted.

Linux memory readings cover the whole cgroup, including Go, any native allocations
and charged file cache. No cache bytes are subtracted as guaranteed headroom.
This can conservatively postpone work even when some cache is reclaimable.
CPU adaptation currently requires cgroup v2 quota/usage readings; cgroup v1
memory limits are supported. A non-container development process is explicitly
unmanaged.

The controller is process-local. It does not reserve ClickHouse/Postgres server
memory, throttle user-facing queries in another process, control a separate disk
scanner, or provide cluster-wide admission. Existing single graph-owner deployment
constraints still apply. It does not silently shrink inventory coverage, truncate
relationships, accelerate periodic schedules or convert partial work into success.

The earlier no-swap integrated cohort on a 4 GiB worker was OOM-killed before its
first verified wave. That failure remains a capacity result for its exact source
and configuration. Unit/native/queue tests of admission do not supersede it or
establish capacity for a million assets and tens of millions of findings.
See [sizing and measured cohorts](performance/sizing.md) for the evidence boundary.

## Measured behavior

The [recorded results](performance/results/worker-capacity.json) use Go 1.26.11
on Linux ARM64, ClickHouse 26.8.34.13, one 1-CPU/4-GiB worker, a 2-CPU/4-GiB
ClickHouse container with a 3-GiB server cap, and 1-CPU/1-GiB Postgres. Swap is
disabled for all three. The fixtures use synthetic collector Results, real
storage and queue workers, and the graph engine as it was then (the former cgo engine;
see [ADR 101](adr/101-native-graph-engine.md)). Each is one run, not a
statistical throughput comparison.

| Cohort | Outcome | Reads | Worker sampled peak |
| --- | --- | --- | --- |
| 5,000 assets, 25 scopes, admission enabled | Six lifecycle waves pass in 41.89 seconds; each wave drains in 5.35–8.88 seconds. All expected static severity factors match, including deletion and reappearance. | 164 successful; no errors | 347.4 MiB total cgroup usage |
| One-million-asset target, 512 scopes, prior ungated source | OOM-killed before the first verified wave | 864 successful before death | No successful capacity claim |
| Same large target and resource limits, admission enabled | Manually stopped after 647.79 seconds of the initial wave because repeated native headroom refusals left the graph behind progressing inventory. No OOM observed; no completed wave. | 2,588 successful; no errors | 2.22 GiB total cgroup usage |

The large diagnostic completed 352 of 512 sync jobs, 5,437 enrichment jobs,
63 correlation jobs and 10 graph jobs. It retained 1,123 pending jobs and no
recorded failed attempts. The last successful graph held 450,854 source nodes
and was 307.77 seconds old at the stop. Fourteen graph deferrals did not consume
failed attempts. The 31,578 recorded application-user SQL terminal events (including bootstrap
and settings reads) contained
no exceptions; abrupt test interruption can omit in-flight terminal events.

Inventory-page p95/p99 latency during that partial run was 191/237 ms; findings
pages were 184/237 ms and summaries 129/155 ms. Stable-node graph reads were
1.35/3.28 ms, which proves availability of that node, not current graph coverage.
Completed sync jobs had created-to-completed p95 of 503 seconds, with 160 syncs
still unfinished. This includes queueing, deferral and execution; it is not pure
queue wait or an upper bound for pending jobs.

The coincident worker/database cgroup peak was 4.60 GiB, aligned within 230 ms,
including charged cache. The lower partial-run peak is **not** an equal-work
memory improvement: the old process died and the candidate stopped without
completing the dataset. The native reservation is conservative and does not
measure the minimum RAM needed. This diagnostic establishes neither a million-
asset capacity pass nor a freshness-deadline failure: the changed-data wave and
its 30-minute static-factor window never began. Its target is about 10,392
findings, not 20 million.

Two earlier controller diagnostics are retained: an initial small run exposed
idle gaps from durable admission delays; a later large run exposed a heavy
waiter's reservation surviving its snooze. The current controller retains ordering only while a live waiter exists. A later
ordering regression showed that newly queued heavy jobs could bypass an earlier
light waiter; the checkpoint uses individual admission tickets to prevent that. Focused queue tests also cover pressure
cancellation after committed sync writes, restart/retry, and an admission
deadline with `MaxAttempts=1`. They do not turn the incomplete large run into a
capacity pass.

For an isolated smoke replay, use a fresh output directory and a dedicated Go
cache:

```sh
mkdir -p /tmp/vulngraph-capacity-go-cache
GOTOOLCHAIN=go1.26.12 PERF_ENVELOPE_SWAP=disabled \
  PERF_LINUX_GO_CACHE=/tmp/vulngraph-capacity-go-cache \
  bash scripts/benchmark-connector-envelope.sh smoke /tmp/vulngraph-capacity-smoke
```

The runner records exact source/configuration, SQL costs, job states/timings,
resource samples and exit status. Failed runs retain their isolated containers;
`retained-stores.txt` identifies them for inspection and later explicit cleanup.
The `million` profile is a separate, expensive diagnostic, not a required PR or
main-branch test. Preserve failures and queued work when assessing a deployment.


### River admission and rescue

River measures a running attempt's age from the PostgreSQL fetch timestamp. Before a capacity-managed job starts, the worker reserves its configured execution timeout and a one-minute margin before rescue. If too little time remains, the job snoozes without consuming an attempt.

River rescues a running job only after the larger of its client-wide age (one hour) and the kind's timeout, so it cannot rescue one kind sooner. Two short-lane kinds get their own rescue age: their execution limit, five minutes for admission and one minute of margin. An enrichment batch (5 minutes) is rescued after 11 minutes and a connector sync (40 minutes with its write reserve) after 46. The River-electable process checks for them every minute and applies River's own rescue update (`JobGetStuck`, `JobRescueMany`): retryable while attempts remain, otherwise discarded, and a job someone asked to cancel is left to River. The capacity horizon for those kinds is the same age, so a sync can wait up to about 5 minutes for admission. Every other kind keeps River's age.

A sync that the worker's own shutdown cuts off (a deploy, a Spot reclaim) snoozes instead of failing, so it spends no attempt. It records the sync as interrupted, never as a success.

Image sweeps and disk-volume scans keep their 60- and 90-minute execution limits. They advertise rescue ages of 65 and 95 minutes, respectively, leaving four minutes for admission and one minute for clock differences and cooperative shutdown. Recovery after a crash can therefore take five minutes longer for those two kinds. All leader-eligible clients need the updated registrations for those rescue ages to apply throughout the deployment. Worker, database and leader clocks must agree within the margin. A callback that continues running after cancellation can still overlap a rescued attempt.
