# Faster performance feedback

Use a full estate run to confirm a candidate, rather than to discover every
failure. A small test can establish an invariant or reproduce a bottleneck;
it cannot prove whole-estate capacity by multiplying its elapsed time.

## Short regression pass

`scripts/check-dense-feedback.py` selects existing regressions for capacity,
enrichment, or finding readers. It prints its plan by default. To execute:

```sh
python3 scripts/check-dense-feedback.py --area capacity --run --out /tmp/vg-capacity-check
python3 scripts/check-dense-feedback.py --area enrichment --run --out /tmp/vg-enrichment-check
```

The runner pins Go 1.26.11, uses the race detector, records source and output
hashes, stops on the first failed group, and rejects missing or skipped tests.
Its default 180-second group timeout includes compilation; this is a feedback
limit, not a performance SLA. A cold build can need preparation first. Reports
must live in a fresh directory outside the repository. It does not provision
infrastructure, alter runtime limits, or certify capacity.

The optional `--layer store` adds selected real ClickHouse/PostgreSQL/River
regressions. Run it inside an isolated Linux network namespace: some existing
jobs fixtures still use the literal
`postgres://graph:graph@localhost:5432/graph?sslmode=disable`, so an arbitrary
environment URL does not redirect every test. The runner rejects a different
Postgres URL. Use disposable databases with current migrations, the normal native
library setup, and `TEST_DATABASE_URL`, `TEST_CLICKHOUSE_URL`, and
`TEST_CLICKHOUSE_ADMIN_URL`. Set `DENSE_FEEDBACK_ISOLATED=1` only after checking
those destinations. These tests write fixture data. Never point them at a
customer database or an active performance cohort. A skipped fixture is a
failed gate, not a successful check.

## Preserve the failure mechanism

| Suspected problem | Short experiment | What still needs larger confirmation |
| --- | --- | --- |
| Memory admission or reclaim stall | Deterministic telemetry transitions, active callback that ignores cancellation, then an isolated low-memory real-cgroup probe | Retained native state, simultaneous queries, whole-process peaks and tail latency |
| Queue priority, lost retry, cache invalidation | Small real-PG shard with conflicting revisions, cancellation and restart | Sustained arrival rate, transaction contention and total backlog |
| Cursor starvation or periodic delay | Explicit clock/tick tests, a cache-hit prefix plus changed tail, full-page EOF and wrap | Actual ordinary cadence, source-pass duration and all-ID freshness |
| Wide join or aggregation | Exact-output component comparison on a retained large table; run only the affected query and its competing readers | Ingestion/merge contention and combined resource pressure |
| High Go allocation | Bounded page replay with wide rows and the real production governor | Total live graph, indexes, driver blocks and concurrent retained results |

A smaller memory limit can reproduce a pressure transition with less data.
That proves the controller's behavior at that transition, not that memory grows
linearly. Likewise, a tiny SQL fixture proves lifecycle semantics but may never
build enough join state to expose the actual cost. Keep a large retained query
fixture for that purpose; avoid repeating cold ingestion just to measure a query.

## Gate the next long run

Before launching another estate replay, record one hypothesis and require:

1. The original behavior fails the focused regression or measured cost boundary.
2. The candidate passes it with exact outputs and no hidden skips.
3. Matched component measurements include successful timings, errors, memory,
   CPU, logical reads, physical I/O and any deferred merge work as applicable.
4. Admission rate, pass width, scheduling eligibility and remaining backlog make
   the declared deadline plausible. Use unique coverage where available; summed
   retries or completed job counts are not proof of unique findings processed.
5. The fixed source, resources, arrivals, oracle, deadlines and failure stop are
   declared before launch. Required full validation and protected CI still apply.

For scheduler tests, manually driven ticks or accelerated clocks are useful
diagnostics. They must be labeled and cannot replace the ordinary-cadence
acceptance run. Preserve skew, wide values, latest-row history, resolved/orphan
rows and competing reads where they affect the mechanism. Do not assume a
uniform one-percent sample has the same thresholds as the estate.

After a failed full run, retain the evidence and extract a smaller reproduction
of the new failure. Do not repeat the full run merely because a component got
faster. Existing evidence can be reused only when its source and execution
assumptions still match; an explicit change in settings or scheduling starts a
different comparison.
