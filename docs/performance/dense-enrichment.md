# Dense finding processing

This report covers work on synthetic estates with one million assets and twenty
million active findings. It separates component comparisons from full lifecycle
attempts. The fixtures use real ClickHouse, PostgreSQL, River workers and native
Ladybug; collector responses are synthetic. They do not measure provider APIs.

The latest completed full retained-lifecycle attempt passed four of six phases,
including a complete 20m static-factor witness within 1,606.823 seconds. It failed
a ten-second findings request during deletion. Reappearance and final drain were
not accepted. Most component results below therefore support individual changes,
not a supported estate size or complete current-source cold-start guarantee.

The density is deliberately uneven: 50,000 assets each have 300 findings,
50,000 have 60, 150,000 have 10, 250,000 have two, and 500,000 have none. Across
512 collection scopes, the changed wave updates 10,392 asset names and changes
138,290 associated findings from high to critical severity. Every freshness
witness checks the full 20 million finding set, including unchanged findings.
These are fixture counts, not a claim about a typical customer estate.

The processing contract is described in [bounded enrichment work](../specs/bounded-enrichment-work.md).
River retains execution and retries. PostgreSQL holds bounded finding revisions;
small hydrated batches read and score current facts. Finite source-key passes
preserve progress independently of score/resolution changes. The scoring formulas
and enrichment ownership remain unchanged.

## Component measurements

The [component record](results/dense-finding-components-2026-11-30.json) retains
sample scopes, query costs and source-artifact hashes. Later query comparisons
use named intermediate controls. They are not cumulative speedups over original
main and cannot be added to predict total pipeline time.

| Operation and fixture | Control | Candidate | Qualification |
| --- | ---: | ---: | --- |
| Ranked List, retained 20m findings; six operations per variant | 4.024 s median; 1,027.5 MB maximum query memory | 2.179 s; 45.8 MB | Exact output hashes; control already has bounded full-query settings. |
| Ranked probe requiring fallback; three operations per variant | 4.009 s median | 5.114 s | Insufficient valid positive candidates adds a query before full selection. |
| Resolution candidates, 1,000 resource IDs; no relevant CSPM/IaC rows in 20m fixture | 330.649 ms median | 7.728 ms | Exact six-field outputs; an empty relevant-source case. |
| Same resolution lookup, populated 2m fixture | 197.601 ms median | 84.686 ms | Returns 13,334 candidates; not populated 20m proof. |
| Drift enumeration and fingerprint inputs, first 1m fresh keys; three alternating pairs | 22.662 s median; 2,199 queries | 7.697 s; 123 queries | Fixed clock/read-only cache/nil fingerprint graph; no scoring or concurrent ingestion. |
| Idle pressure recovery, two alternating pairs in 2 GiB containers | 131.684 s median | 0.104 s | Controlled discarded-heap setup, 100 ms observation resolution; not estate throughput. |

The fused drift projection raises query-state memory: experiment-wide query
maxima were 19.97 MB versus 36.96 MB, while the median of per-arm maxima was 11.57 MB
versus 29.29 MB. Three actual-reader confirmations completed in median 7.541 s,
with a maximum 41.25 MB query state. See the
[projection record](results/findings-drift-projection-2026-11-30.json).
The [idle recovery record](results/worker-idle-recovery-2026-11-30.json)
distinguishes collection duration from observed recovery and unequal wait CPU.

Earlier bounded-query comparisons retain smaller-case costs: at 2m findings,
unfiltered Summary median rose from 146.199 to 182.676 ms and query memory from
353.06 to 356.65 MB. A selective-source Summary used less memory but took longer.
Subsequent List shapes were measured against those intermediate readers; the
history does not establish that every final filter is faster than original main.
Query `read_bytes` reports logical processing, not physical disk traffic.

A later focused comparison changes only the unfiltered Summary join to
`full_sorting_merge`, with a 128 MiB external-sort threshold. SQL, latest-row
semantics, source-filtered Summary and the ten-second deadline stay unchanged.
On an aged 20m-finding clone, three alternating actual-reader pairs ran Summary,
List and Signals concurrently. Summary median latency was 5.372 versus 2.512 s;
maximum query memory was 942.63 versus 483.01 MB. Total Summary query CPU over
three calls was 38.051 versus 23.190 CPU-seconds. All 18 operations returned
matching outputs with 24 terminal queries and zero exceptions. Both controls
also passed: this paused-merge, read-only comparison does not reproduce
concurrent ingestion or the earlier process memory state.

At 20k findings, unfiltered Summary median was 6.413 versus 5.155 ms and maximum
query memory 7.26 versus 4.74 MB. At 2m it was 181.853 versus 150.605 ms and
354.78 versus 163.87 MB. Logical bytes read rose in these smaller cases; the
source-filtered path retained its prior policy. Real-store tests preserve
resolution, reappearance, late versions, unmatched and cleared enrichment,
cross-source identities and routing filters. The
[Summary comparison record](results/findings-summary-join-2026-11-30.json)
retains the exact scopes and tradeoffs. Integrated acceptance remains separate.

Cold backfill pages now discover candidate IDs using physical severity matches,
then check the latest source-scoped finding and enrichment state. Historical
matches can cause extra work; they cannot establish current eligibility. The
cursor follows those raw candidate IDs, including resolved or already-enriched
rows. A severity change behind the cursor is still next-pass work.

Three alternating one-million-key pairs, with high-severity history retained for
every current critical finding, reduced the complete critical pass median from
2.713 to 0.072 seconds and queries per pass from 124 to three. The high pass
retained one million keys and rose from 2.756 to 2.802 seconds; maximum query
memory rose from 7.38 to 10.68 MB. On the retained aged 20m store, one
candidate-first critical comparison took 2.371 versus 92.177 seconds, with 18
versus 2,443 queries and identical empty eligibility. It enumerated 138,290
physical critical candidate IDs rather than all 20m IDs. The high comparison on
that store covers only four pages, not a complete pass. See the
[cold candidate record](results/findings-cold-candidates-2026-11-30.json).
These are enumeration costs, not scoring throughput or lifecycle completion.

## Reusing the ranked selection

The first ranked prefix query referenced the same common-table expression twice.
On the pinned ClickHouse version this repeated its enrichment scan. Materializing
the at-most-128-row ranked result makes both uses read the same computed result.
The source aggregation still reads the latest enrichment corpus. Global-ID
resolution, latest zero-score clearing, cursor ordering, fallback, hydration and
the ten-second deadline are unchanged.

On the stopped failed-V9 clone, three alternating actual-reader pairs per page
returned identical full rows in both pages. First-page median latency changed
from 2.208 to 1.099 seconds and query CPU from 4.819 to 2.390 CPU-seconds. Logical
rows read, including hydration, changed from 40,327,242 to 20,189,342. Maximum
query memory was 49.42 versus 47.57 MB. Second-page medians were 2.194 versus
1.084 seconds. A separate simultaneous List/Summary/Signals pair returned the
same outputs; List took 3.317 versus 1.692 seconds. Summary and Signals code was
unchanged, and the single pair does not establish their independent improvement.

The database parts were held constant and merges paused. Both controls passed;
there was no ingestion or native graph work in this component probe. Literal
latest/lifecycle/cursor/fallback tests and a SELECT-only account also passed;
explicit temporary-table DDL remained denied. The 32 measured query terminals
finished without exceptions. See the
[ranked materialization record](results/findings-ranked-materialization-2026-11-30.json).
The earlier fallback timing above belongs to the earlier reader and is not a
remeasurement of this candidate. Integrated deletion/reappearance validation
remains separate.

A subsequent targeted deletion/reappearance replay used that materialized reader.
All 4,688 recorded interactive reads succeeded, and deletion passed its independent
output checks. Reappearance did not finish its first drain within the separate
1,800-second overall limit. The strict audit also found 14 sync attempts that
failed to read finding observation history and then recovered on retry, plus one
unfinished sweep. The replay remains failed. Its full 20m post-stop factor match
does not establish a completed reappearance or final drain. See the
[failed deletion replay](results/dense-deletion-replay-2026-11-30.json).

## Finding observation history

The failed deletion replay exposed 14 recovered sync errors in the finding
first-observation reader. It issued 88,497 narrow history queries across the
replay. Individual query duration was small (10 ms median, 497 ms maximum), but
the method shares a 60-second deadline across all batches and database-admission
waits. The fixture's ten largest scopes each contain about 351,600 findings.
A complete history read for one such scope required 704 queries. This does not
identify every source of integrated queueing delay; overview reads still used
more total query CPU.

For requests above 500 IDs, the candidate transports IDs as query-local native
input, bounded to 10,000 IDs and 1 MiB of raw ID bytes per query. Smaller requests
keep the original literal-query path. The global-ID timestamp aggregates,
unknown-date behavior, failure-before-write policy and 60-second deadline are
unchanged. These are transport bounds, not bounds on the caller's complete
result or Go heap.

On the retained 20m store with fixed parts, three alternating large-scope pairs
reduced queries from 704 to 36 and median elapsed time from 2.076 to 0.376 s.
Two alternating pairs of 20 concurrent scopes (ten large, ten small) reduced
queries from 7,130 to 370 and elapsed time from 5.536 to 1.300 s. Median total
query CPU for that concurrent group fell from 28.662 to 4.202 CPU-seconds and
logical reads from 12.206 to 1.364 GB. Experiment-wide maximum query memory
increased from 6.67 to 22.67 MB. Allocated Go bytes for the entire concurrent
group were about 2.34 versus 2.17 GB; these are cumulative allocations, not peak
resident memory.

All returned ID/date hashes matched. Literal tests cover latest observation,
first-seen dates across sources, unknown dates, reappearance, long and escaped
IDs, cancellation and oversized input. A SELECT-only reader succeeded while
explicit temporary-table DDL remained denied. The first cost probe stopped on
an incorrect near-uniform scope-size assertion before timing; its corrected
replacement uses the actual large/small scope mix. Elapsed measurements include output sorting and hashing; method-only call
timings are retained separately. Both controls pass in this read-only experiment. It does not prove that the integrated timeouts or complete
lifecycle are fixed. See the [history transport record](results/finding-observation-history-2026-11-30.json).

## Integrated evidence boundary

The cold 20m attempt and the separate retained restart/lifecycle runs keep their
original outcomes. A post-stop audit verified 20m current static severity factors
in retained cold state; that did not backdate initial completion. RestartV6
verified all 20m changed factors within 1664.785 s of the changed wave, before its
1800 s deadline, but failed the later partial-update overlap requirement. Only
restart, unchanged and changed phases passed. The final diagnostic factor scan
was not a post-drain lifecycle witness. V6 remains failed.

Restart V7 exercised idle reclamation five times, with no OOM, swap, new job
error attempts or unfinished jobs. It nevertheless failed the changed-factor
deadline: only restart and unchanged phases were fully verified. The final
diagnostic audit matched all 20m factors but started after the deadline. Its
1,766.768-second changed-wave drain time is not a complete freshness witness.
The 2,442-page drift pass started 1,123.442 seconds after the change and took
560.982 seconds. Those timings motivated a startup-only scheduling offset.

The new policy retains fifteen-minute recurrence and the initial eight-minute
stagger; later ticks no longer add that delay. Small unit and real-Postgres tests
verify eligibility and singleton behavior. V8 completed an independent check of
all 20m changed factors in 1,481.422 seconds, inside the 1,800-second deadline.
Restart, unchanged and changed phases passed. It then failed two Summary HTTP
reads at the unchanged ten-second deadline during partial omission. That phase
completed ten sync jobs before stopping and did not reach its overlap threshold.
There were 6,604 successful reads and two read errors; 13 new canceled job error
histories and 559 unfinished jobs remain in the retained evidence. No OOM or swap
occurred. V8 remains failed, and its final diagnostic factor match is not a
post-drain lifecycle pass. More admitted passes can increase aggregate work, and
arrival phase still matters. No full six-phase or deployment-size acceptance is
claimed from component results.

A separate partial-only replay with the Summary change finished all 512 sync
executions and reached its quarter-scope overlap checkpoint in 104.413 seconds.
It recorded 2,232 successful reads and no recorded read errors, including 270
successful Summary calls with a 3.117-second median and 5.192-second maximum.
It nevertheless exceeded the 900-second test limit while the backfill and drift
sweeps remained active. No partial phase was fully verified. The post-deadline
diagnostic scan matched all 20m static factors; that is not a post-drain witness.
Two new canceled sweep attempts and five SQL exceptions at the stop remain in
the failed evidence.

The next partial-only replay, with cold severity candidate filtering, also
exceeded its unchanged 900-second drain limit. All 512 sync scopes completed;
2,213 recorded reads succeeded with no recorded errors. Backfill finished, but
one ordinary drift sweep remained. Three SQL exceptions and one sweep
cancellation occurred at shutdown. No OOM or swap occurred. It does not establish
a complete partial phase or a final post-drain factor audit.

A separate one-million-key warm continuation comparison used actual River
scheduling and PostgreSQL cache reads. Three alternating pairs reduced median
sweep callback completion from 15.844 to 7.941 seconds by allowing a soft
five-second / 512K-key execution slice instead of 64K keys. Each arm checked the
same independently hashed million IDs in 123 pages; all 738 tagged queries
finished without exceptions. Page and logical-byte bounds were unchanged, and
allocation remained about 4.06 GB per pass. The cache made 8,057 calls per arm.

This has a responsiveness cost: with nine of ten queue slots deliberately held,
a priority-one probe waited a median 4.023 seconds instead of 0.510 seconds from
enqueue start. That is an observation, not a maximum latency guarantee. The
measured arms hit the key ceiling and EOF; a separate real-PostgreSQL slow-page
test exercises time-based yielding, durable restart and in-page cancellation.
The synthetic blocker jobs' final cleanup states were not independently audited.
The component has no scoring, graph fingerprint lookups, ingestion or production
capacity middleware, and does not establish 20m freshness or integrated capacity.
The [continuation comparison record](results/enrichment-continuation-2026-11-30.json)
retains all six samples and the scheduling qualifications. A same-resource
partial replay completed with the failed outcome described below.

The declared retained cohort uses one 4 CPU/16 GiB worker, 10 CPU/8 GiB ClickHouse
(6 GiB server/2 GiB query/four query threads), and 2 CPU/2 GiB PostgreSQL, with swap
disabled. It retains ordinary periodic enrichment and daily reconciliation,
finite-cursor behavior, the 1800 s complete changed-factor witness and a 5400 s
overall limit. The existing five-minute overlap requirement is unchanged.
Clones preserve cache, queue, cursor and inherited error history. Manual final
graph publication and its cost remain explicit in the harness.

Read load is four serial lanes: asset List, finding List, finding Summary and a
native lookup of the stable sentinel asset. Each lane uses a one-second ticker
and waits for its current request to finish; slow requests reduce its achieved
arrival rate. The three HTTP lanes have ten-second client deadlines and exercise
the domain handlers over loopback, without authentication middleware or a
browser. This is bounded concurrent read coverage, not an open-loop request-rate
benchmark or proof of arbitrary Cypher/BFS query performance.

These runs omit the production graph provider from input fingerprint checks;
static severity-factor equality does not prove every graph-dependent scoring
input. They also do not establish uninterrupted cold six-wave completion,
all populated correlation families, multiple replicas, provider throughput,
sustained arrivals, minimum RAM, 24-hour stability or full-profile coverage.
The [sizing guide](sizing.md) distinguishes measured cohorts from target profiles.

The continuation-policy partial replay also reached its unchanged 900-second
diagnostic limit. All 512 sync scopes completed; 2,131 recorded reads succeeded
with zero recorded read errors. Backfill completed. The ordinary drift sweep
started at 09:10:20 UTC and durably enumerated 18,956,288 of 20m expected finding
IDs before the stop, leaving 1,043,712. That is cursor coverage, not a scoring
freshness witness. Its 2,315 finished queries took 201.564 seconds in total over
a 380.467-second span; intervening time includes client decoding, PostgreSQL
cache/checkpoint work and scheduling, and cannot be called pure polling idle.

The post-stop diagnostic matched all 20m static factors, but no complete partial
phase or final post-drain audit was accepted. Two client-canceled SQL queries
and one canceled sweep attempt at shutdown remain in the failure record.
There was no OOM or swap; PostgreSQL reached its 2 GiB cap with 21,263 recorded
`memory.events.max` events. No changed-wave deadline ran in this cohort.

A separately declared checkpoint recovery used the same source and resource
limits, with no new connector collection. It resumed the saved cursor, completed
the remaining work and verified exact outputs plus all 20m current static
factors after the final drain in 398.258 seconds. All 948 reads succeeded;
8,261 recorded SQL terminals finished without exceptions. All 15 inherited
error histories were preserved and their jobs completed, with no new error
attempts or unfinished work. No swap or OOM occurred. PostgreSQL again reached
its 2 GiB cap, recording 11,298 memory-limit events.

This is successful recovery evidence. It does not backdate the failed
15-minute collection phase, prove a new changed-factor deadline or establish
an uninterrupted six-phase run. The fresh worker also lacked the earlier
process's accumulated heap. The [recovery record](results/dense-checkpoint-recovery-2026-11-30.json)
retains those limits and the exact checks. A full current-source lifecycle
confirmation remains pending.

The later full retained restart V9 passed restart, unchanged, changed and partial
omission. A complete independent 20m static-factor audit finished 1,606.823 seconds
after the changed wave, inside the unchanged 1,800-second deadline. It then failed
in confirmed deletion: one findings request crossed its ten-second HTTP deadline.
Selection consumed 9.869 seconds; the following 97 ms hydration produced a broken
pipe after the client timed out and before global shutdown. The SQL exception
remains a workload failure.

V9 recorded 9,856 successful reads and that one timeout, with no new PostgreSQL
job error histories but 141 unfinished jobs. No measured process used swap or
was OOM-killed. The aligned worker/database peak was 22,383,493,120 bytes;
PostgreSQL reached its 2 GiB cap with 59,027 memory-limit events. Neither survival
nor the four earlier phases accepts deletion, reappearance or the absent final
drain. The [failed lifecycle record](results/dense-lifecycle-v9-2026-11-30.json)
retains checks, reader tails, costs and raw evidence hashes. The later materialized
ranked-query candidate must establish its own integrated outcome.

### Checking the highest stored scores against current findings

For an unfiltered positive-score page, the reader takes up to 128 stored
score/ID pairs after the cursor, ordered by score and ID. It reads the latest
scores and resolution states for those IDs. Every unseen current pair ranks
at or below the cutoff because the current pair itself exists in storage.
A page is usable only if enough distinct open findings still match their
sampled scores. A short page or conflicting scores at the latest timestamp
uses the ordinary full query. A cleared historical high score cannot win.

On a retained 20M-finding fixture, the median actual List call across the
first two pages went from 1.087 s to 0.084 s, including hydration. In separate
120-second fresh-process reappearance bursts, List p95 went from 2.75 s to
0.38 s. Both bursts met the ten-second HTTP deadline. The control started
171 syncs and the candidate 120, so this comparison does not establish a
change in whole-pipeline throughput. The [result record](results/findings-raw-prefix-2026-11-30.json)
includes the competing reads, counts, memory, query CPU, and scope.
