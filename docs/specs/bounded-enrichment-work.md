# Bounded enrichment work

This change separates durable finding invalidations from the size of a hydrated
scoring batch. River still executes and retries jobs. PostgreSQL records which
finding revisions need work; ClickHouse remains the source of finding facts and
scored outputs. The scoring rules and producer/enrichment write ownership in
[ADR 075](../adr/075-enrichment-write-ownership.md) are retained.

## Why the execution unit changes

With millions of findings, a job and several database round trips per finding
make queue bookkeeping and repeated reads a substantial part of scoring cost.
Increasing the hydrated batch without a bound would trade that work for larger
memory spikes. The new path admits compact IDs independently of the smaller
scoring unit and retains failed or superseded revisions for replay.

| Boundary | Limit | What it bounds |
| --- | ---: | --- |
| Pending shards | 64, selected by a stable hash of finding ID | Execution ownership and pending accounting |
| Pending work per shard | 512 IDs and 1 MiB of ID/source payload | Retained logical pending state |
| Admission request | 1,024 IDs and 1 MiB of ID/source payload | One compact admission transaction |
| Scoring unit | 128 findings | Hydrated rows evaluated together |
| Batch execution | At most 16 units; 5-minute timeout; a unit starts with at least 150 seconds left | Work before yielding to other jobs |
| Unit preparation | 60 seconds, or until 90 seconds before the job deadline | Findings prepared before the prefix is scored |
| Source page | 8,192 raw keys and 1 MiB of retained ID bytes | Enumeration progress |
| Fused drift projection | 4 MiB of modeled projected data | Retained narrow fingerprint inputs |
| Sweep execution | Soft five seconds or 512K requested raw keys | Enumeration before continuation; time checked between pages |

The sweep time limit does not interrupt an in-flight page or commit. A page can
take longer than five seconds. Longer slices reduce rescheduling but can delay
other jobs when all queue slots are occupied.

These are row and logical-byte limits. They do not bound driver buffers, Go
allocator overhead, native graph memory, total PostgreSQL storage or the sum of
concurrent work. A large returned projection can fail explicitly rather than
silently advance the checkpoint. Worker capacity admission remains a separate
control; it is not a proof that every permitted operation fits its process cap.

## Durable admission and execution

A finding ID is the pending-work identity. Its source is a read-pruning hint,
not a second ownership key. Admission locks affected shards in ascending order,
checks every shard before writing, and commits pending revisions and River
wakeups in one PostgreSQL transaction. Full capacity rolls the request back.
The caller can retry a smaller raw-key prefix; it does not advance a sweep
cursor past an uncommitted prefix.

A processor reads at most 128 pending IDs, fetches current finding inputs and
uses the same preparation, scoring and downstream policies as singleton work.
Acknowledgement deletes only the revision it processed. A newer invalidation
for the same ID survives. At an empty page or bounded slice boundary, current
job completion and any required successor share the shard lock and transaction.
A concurrent enqueue cannot disappear between an empty-page check and job exit.

A unit is also bounded by time. Preparation reads each finding's graph signals,
so the processor stops starting new findings after 60 seconds, or 90 seconds
before the job's deadline, whichever is first; it always prepares the first one.
It scores and persists the prepared prefix and reports how many leading IDs it
handled, and only those are acknowledged. The rest keep their pending revisions,
and the slice yields to a successor. A job starts another unit only while at
least 150 seconds remain before its deadline. A unit cancelled by the deadline
still errors and acknowledges nothing, so it is retried, never passed.

Urgency is preserved in both pending rows and wakeups. A queued lower-priority
wakeup can be transactionally replaced using River's supported APIs. The old
job records the exact successor. Running work is not canceled for promotion;
it reads urgent pending rows and yields to a successor at the current required
priority. Canceled promotion jobs are not automatically ignored in failure
accounting: their successor, shard, queue, priority and error history must agree.

A repeatedly failing finding can still block its bounded page or shard. The
change preserves retry visibility; it does not introduce poison-row isolation
or claim that a discarded job is completed work.

## Changes a sync made

A sync writes every finding it observed, changed or not, so that a finding
which stops being reported can be told from one that still exists. It offers
for enrichment only what it created or changed. `RecordObservedChanges` compares
each observed finding with its stored latest version, in the same bounded read
that pins the first-seen date, using the static enrichment fingerprint as the
definition of an input. A finding on an asset the sync found changed counts as
changed even when its own row is identical. A finding re-observed unchanged is
not offered: its score already reflects those inputs, and inputs outside the
finding row (graph context, feeds, ownership) remain the drift pass's and the
freshness backstop's to detect.

The two kinds of offered finding are recovered differently when admission is
refused, so they are queued differently:

| Finding | Queued as | If pending is full |
| --- | --- | --- |
| New (no stored version) | Admitted directly | Left to the never-enriched backfill, which enumerates exactly these |
| Changed or reopened | One `finding_changes` batch in ClickHouse and one `enrich_changes` job | Stays in the batch; the job waits and continues |

A changed finding still carries its previous score, so no backfill finds it and
only a drift check would. Its identifier is therefore kept. The batch holds
identifiers only, keyed by batch then finding ID. The `enrich_changes` job pages
it 1,024 identifiers at a time into the pending shards and yields after 16
pages. Its arguments are the batch name and the last admitted identifier: a
successor is inserted in the transaction that completes the current job, and a
slice that admitted nothing snoozes with its arguments unchanged. Pending
capacity therefore limits how much is admitted at once, not how much one sync
may change, and PostgreSQL holds one job row per batch rather than one row per
changed finding.

The batch write is ClickHouse and the job insert is PostgreSQL, so a crash can
lose either. Neither is repaired in place. The drift pass re-finds those
findings because their stored inputs no longer match their cache entry. Batch
rows expire after seven days. A replayed slice or a duplicate job admits the
same identifiers again; the batch worker's change-gate scores each at most once
per change.

## Cache completion and publication

Before scoring, the worker conditionally installs an unfinished cache token
against the cache entry it actually read. Concurrent invalidation or creation
prevents that installation from silently overwriting the new state. The marker
retains prior timing and context history but cannot satisfy normal freshness or
version-only shortcuts.

The worker checks cancellation between scoring and downstream work, and before
final cache completion. Completion replaces only its own token, preserving an
explicit invalidation or failed-alert clearing that happened meanwhile. Cache
completion failures are logged; an unfinished token causes a later sweep to
retry rather than declaring the input fresh.

Finding scores, signals, downstream actions and PostgreSQL acknowledgement are
not one cross-database transaction. A crash may leave visible outputs and repeat
some work. The protocol prevents an untouched remainder of a batch from gaining
a fresh cache fingerprint; it does not promise atomic output publication or
exactly-once external delivery.

## Finite source passes

Backfill and drift have separate durable progress. A pass captures source/key
ranges and a cutoff, then advances using the original raw key order. Resolution,
missing enrichment and eligibility filters cannot remove the key needed for
progress. Exact full pages, deleted cursor rows and byte-clipped prefixes retain
explicit EOF semantics. Requested-key accounting bounds the number of source
pages per execution, not physical rows read inside ClickHouse aggregation.

Drift reads the raw key page and narrow fingerprint fields in one statement with
a shared per-table storage snapshot. It checks current fields against cached
inputs before admitting work. Fresh findings do not acquire new pending work,
and the check never acknowledges an already pending revision. Dirty findings
still receive a full current read in the scoring worker. Cache-read failures
conservatively admit work; source-query failures do not advance progress.

Cold backfill keeps its own eligibility reader. A successful physical-absence
probe may skip an empty severity range. Retained old versions can cause extra
work but cannot justify a false absence. A failed probe propagates an error;
negative results are not remembered across passes.

The ordinary scheduler repeats every 15 minutes. Its first local constructor
invocation schedules the job eight minutes later to stagger startup; subsequent
ticks create immediately eligible work. Existing scheduled or running singletons
keep their scheduled time. A newly constructed registration has its own startup
stagger; a leader change that reuses the registration does not reset its state.
This removes a recurring eligibility delay, not the periodic interval. It can
admit more passes and increase total database and worker work. It does not imply
an eight-minute improvement for every arrival phase or a fixed freshness bound.

Incomplete passes continue as bounded executions; they do not wait for a new
ordinary tick. A completed pass does not start a new pass through its own
continuation. Updates behind an already visited key or after a fresh precheck
may require a later pass. Enumeration, durable admission, scoring and independent
freshness verification are separate milestones.

## Upgrade boundary

Migration `00012_enrichment_pending.sql` adds the pending, shard-accounting and
scan-progress tables. Apply it before starting new workers. Existing singleton
finding jobs remain registered and hand off transactionally to pending work.
Keep pending rows, checkpoints and error history across deployment and recovery.

Migration `00006_finding_changes.sql` (ClickHouse) adds the change-batch table.
Apply it before starting new workers: a sync that cannot write a batch logs the
failure and leaves those findings to the drift pass.

An older binary does not recognize the new batch job kinds. Do not drop the new
tables while compatible work remains. The single-graph-owner worker deployment
strategy is not proof of arbitrary mixed-version consumer compatibility or a
zero-downtime upgrade. Follow the normal migration and graceful shutdown process.

## Validation scope

Real-store regressions cover revision races, full-shard rollback, failed
admission/checkpoint commits, restart and wrap, urgent queued and running
handoffs, late cancellation, cache invalidation, latest zero-score clearing,
source collisions, wide IDs, projection clipping and oversized-row refusal.
Small deterministic tests establish those contracts independently of large-run
throughput.

See the associated dense-workload results for measured query costs, completed
phases and deadlines. Component improvements and static-severity-factor audits
do not establish every graph-dependent score input, all rule families, provider
throughput, multiple replicas, sustained arrival capacity or a 24-hour profile.
