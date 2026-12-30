# Timestamp-history reads during sync

> **Historical engine note:** Measured before [ADR 101](../adr/101-native-graph-engine.md) under the former cgo graph engine's 1.75 GiB `GOMEMLIMIT` governor. The ClickHouse external-data history lookup itself is unchanged.

Before writing a new asset observation, sync carries its original discovery date
forward. Reading full payloads is unnecessary for that lookup. The timestamp
reader now sends larger ID batches using ClickHouse's native external-data
protocol, keeping IDs out of interpolated SQL. Queries remain bounded to 10,000
IDs and 1 MiB of raw ID bytes. The aggregate date calculation is unchanged.

Full-row fallback repositories retain 500-ID batches. Small timestamp requests
also retain the existing literal query. A failed large lookup discards its partial
result and retries the original small chunks, preserving the existing logged,
best-effort date policy. This can add one failed lookup before those retries;
failure latency is not unchanged. Cancellation during history lookup prevents
fallback and durable observation writes.

No database grant is added. The pinned-server regression uses a SELECT-only
account: native ID input succeeds, while explicit `CREATE TEMPORARY TABLE` is
denied. ClickHouse receives native input as
[query-local memory data](https://github.com/ClickHouse/ClickHouse/blob/v26.8.34.13-lts/src/Server/TCPHandler.cpp#L2933).
The permission audit recognizes this specific input use; injected SQL DDL in
the same file still fails the guard, and other external-data uses need review.

## Actual worker measurements

Two comparisons each use fresh stores/processes; the second reverses variant
order. Each process runs one initial observation and three unchanged observations
of 100,000 assets, 99,999 edges and 1,000 provider findings. One percent of assets
have a 16 KiB payload. The collector is modeled at the Result boundary; the real
SyncWorker, CIEM, checks, ClickHouse and Postgres execute. Downstream River jobs
are enqueued, but correlation, graph and enrichment consumers do not run.

| Measurement | Before | After |
| --- | ---: | ---: |
| Initial sync median, two samples | 6.174 s | 5.812 s |
| Unchanged sync median, six samples | 1.554 s | 1.245 s |
| Queries per unchanged sync | 359 | 169 |
| Timestamp-history queries per sync | 200 | 10 |
| Unchanged history-read median | 343.5 ms | 51.6 ms |
| Unchanged history logical read bytes, range | 63.8–104.5 MB | 9.2–14.2 MB |
| Maximum history-query memory, unchanged syncs | 4.05 MB | 8.96 MB |
| Maximum Go allocations per unchanged sync | 1,504.5 MB | 1,495.6 MB |

Every operation passes independent persisted observation/edge readback, unchanged
fingerprint checks, current observation-clock checks and earliest-date checks.
All application queries complete without exceptions. The improvement comes from
fewer database round trips and repeated scans. It does not remove observation or
edge writes; allocation totals change little, and each larger query uses more
memory. Initial reads against empty assets also count the external ID data as
logical read bytes, where the old literal query recorded zero asset read bytes.

The worker runs in a local Linux ARM64 Docker VM with one CPU, 4 GiB RAM,
swap disabled, Go 1.26.11,
GOGC 60 and the production governor's 1.75 GiB Go limit. ClickHouse 26.8.34.13 has
two CPUs, a 4 GiB container, a 3 GiB server limit and two query threads. Postgres
has one CPU and 1 GiB RAM. Runtime readback, source hashes and raw result hashes
are in the [compact results](results/sync-history-2026-11-28.json).

Allocation totals are cumulative Go allocation during the operation, not peak
heap or process RSS. Logical ClickHouse read bytes are not physical disk traffic.
The two comparisons are a component result, not an estate capacity recommendation.

## Guards and reproduction

Unit tests reject a regression to many small projected batches, enforce raw ID
byte limits, isolate failed chunks and reject writes after cancellation. A real
ClickHouse test covers long quoted/Unicode IDs, duplicates, missing IDs, type
changes, current observation fields and timestamp carry-forward. Its exact
terminal-query count protects the native transport from reverting to repeated
small queries.

The opt-in worker diagnostic uses the same isolated runner as the existing
pipeline fixtures:

```sh
PERF_ENVELOPE_TEST='^TestSyncObservationCosts$' \
PERF_ENVELOPE_SWAP=disabled \
bash scripts/benchmark-connector-envelope.sh target /tmp/sync-history-costs
```

Supply the runner's documented Linux Go cache and a fresh output directory.
For a historical control, carry the measurement test into the earlier revision
without changing its runtime implementation. `TestObservationHistoryBatchCosts`
separately compares a frozen literal-query reader with the actual production
reader on three stored versions; it is query-phase evidence.

The workload is `ingest.sync`. Provider transport, many concurrent connectors,
aged sustained writes, downstream queue freshness, recovery and whole-system
resources remain separate acceptance work. This change earns no full-profile
coverage credit.
