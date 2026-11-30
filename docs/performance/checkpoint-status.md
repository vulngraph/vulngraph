# Dense-estate implementation checkpoint — 2026-11-30

This is an **in-progress review checkpoint**, based on `bf155a4e`. The target
remains a synthetic 1,000,000-asset / 20,000,000-active-finding pipeline with exact
lifecycle outputs, ordinary scheduling, bounded resources and a 30-minute
changed static-factor criterion. The full objective is not met. These changes
have not been accepted as a production capacity result or merged into main.

## What is in this branch

- Durable bounded enrichment batches, transactional pending work and source-key
  checkpoints, including recovery, invalidation and priority handling.
- Narrower ClickHouse readers, bounded join/aggregation settings and materialized
  ranked selection for eligible overview requests.
- Bounded native-ID finding observation-history reads, preserving latest
  observation and original first-detection semantics.
- Worker idle-memory reclamation and startup-only enrichment scheduling offset.
- A new admission-order candidate in `internal/worklimit`: earlier light waiters
  get a turn before a later heavy phase; later light arrivals cannot starve an
  earlier heavy ticket. Heavy work remains exclusive and resource refusal still
  defers work. This candidate has focused tests, but no large-estate result yet.

## Evidence and failures

The [implementation and measurements](dense-enrichment.md) distinguish isolated
component results from integrated outcomes. In matched component probes:

- Finding-history reads for twenty mixed scopes fell from 7,130 to 370 queries;
  median measured operation time fell from 5.54 to 1.30 seconds. Peak query memory
  increased from 6.67 to 22.67 MB. This is not a whole-sync speedup.
- Materialized ranked selection reduced median first-page reader time from
  2.21 to 1.10 seconds on the declared retained fixture.
- The full V9 lifecycle verified four phases and a complete changed static-factor
  witness at 1,606.823 seconds, then failed a ten-second List request during
  deletion. It remains failed.
- The first targeted deletion/reappearance replay verified deletion but exceeded
  its 1,800-second limit during reappearance. Fourteen finding-history sync
  attempts failed and later recovered.
- The [second targeted replay](results/dense-deletion-replay-v2-2026-11-30.json)
  completed all sync jobs but again reached 1,800 seconds with an ordinary
  enrichment sweep unfinished. Its trace records 4,997 completed reads without
  errors, but SQL exceptions and a new cancellation attempt remain. The early
  monitor interrupted diagnostic cleanup, so the final report and final
  all-ID audit are absent. No acceptance is reconstructed from partial traces.

The latter runs used a 4-CPU/16-GiB worker, a 10-CPU/8-GiB ClickHouse container
(6-GiB server cap, four query threads), and 2-CPU/2-GiB PostgreSQL, with swap
disabled. These are local test allocations, not minimum product sizing.

## Current scheduling hypothesis

In the second targeted replay, the last periodic sweep's observed query window
contained 1,529 terminals over 762.783 seconds, with 128.473 summed query seconds.
Its largest inter-query gap was 218.831 seconds; 202.783 seconds overlapped heavy
graph/correlation callbacks. Other time includes PostgreSQL reads, fingerprint
checks, checkpointing, queue scheduling and admission. It is not all idle time,
and callback overlap alone does not establish a counterfactual speedup.

The old controller allowed later heavy waiters to bypass earlier light waiters.
A deterministic regression reproduces that behavior. A real River/PostgreSQL
test also reproduces a light job losing its place through the former five-second
admission timeout. The candidate passes both, Linux Go 1.26.11 race tests and
focused vet. It preserves class concurrency ceilings, heavy exclusivity,
cancellation ownership and pressure/headroom refusal.

Ordering is FIFO across heavy barriers, not total FIFO within a concurrent light
cohort. Global admission happens before River's execution timeout; an active
callback that does not return can still delay waiters indefinitely. Retained
queue execution slots and urgent-work latency need review. The candidate has not
yet demonstrated improved integrated completion time.

## Review priorities

1. Trace sync → findings/history → enrichment → correlation → native graph
   publication. Identify repeated work, incorrect dependencies, queue deadlocks
   and consistency boundaries from actual code.
2. Challenge the scheduling hypothesis and new fairness implementation. Check
   liveness for both heavy and light work, pressure cancellation, shutdown,
   persistent graph-headroom refusal and actual lease lifetime.
3. Examine whether source-key sweeps and PostgreSQL cache reads remain adequate
   at twenty million findings, including skew and retained versions. Distinguish
   algorithmic cost from allocated capacity and workload phase.
4. Propose the smallest discriminating tests before another expensive replay.
   State falsifiable outcomes, tradeoffs and what each test cannot establish.
5. Separate concrete defects, unmeasured risks and architectural alternatives.
   A rewrite, a queue replacement or larger limits require a measured mechanism.

Full current-source lifecycle and cold-start completion, final broad validation,
protected CI and merge remain outstanding. The fixture uses synthetic inputs and
a nil fingerprint graph provider; static severity factors do not certify every
graph-dependent scoring input. All rule families, real provider quotas, long
duration stability and a complete production estate remain separate evidence gaps.
