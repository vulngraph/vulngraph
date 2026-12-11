# Dense finding signals for graph refresh

`SignalsByResource` reads current findings and enrichment to populate graph risk
signals. Its previous hash aggregation exceeded the 2 GiB query limit before a
dense graph could load. This happened before native COPY or breadth-first search.

The reader now uses ordered aggregation, bounded aggregation output blocks and
external aggregation, with a grace-hash join for the enrichment side. The SQL
expression, latest-version rules, package membership freshness and clearing
semantics are unchanged. An error still returns no result for publication.

This background full-corpus reader uses the existing **60-second batch-read
budget**, replacing its previous 10-second deadline. A shorter caller deadline
still wins. Interactive request deadlines and deployment memory limits do not
change. The old 10-second comparison failed and remains a failure.

## Measured result

The isolated query fixture has **20 million current findings, 20 million seeded
enrichment rows and one million distinct resource IDs**, with 20 findings per
resource. It is a compact, uniform query fixture; seeding enrichment does not
establish the throughput of the scoring jobs.

| Measurement | Original reader | Bounded reader |
| --- | ---: | ---: |
| Completed reads | 0 / 1 | 3 / 3 |
| Result | Memory-limit error 241 | All one million summaries exact on every read |
| End-to-end read latency | No successful sample | 20.37–20.57 s; median 20.42 s |
| Maximum successful query memory | No successful sample | 0.906 GB / 0.844 GiB |
| Query memory limit | 2 GiB | 2 GiB |
| Background deadline | 10 s | 60 s |
| Logical rows / bytes read per success | — | 40 million / 1.96 GB |
| Maximum client allocations per read | — | 520.89 MB cumulative |

The bounded reads use 31.42–31.72 CPU-seconds and write approximately 775–779 MB
of compressed external data per call, across 831–867 temporary files.
The uncompressed external-data counters are 4.04–4.08 GB per call. These
counters describe spill work, not total physical device traffic or peak temporary
disk occupancy. Disk space and IO are part of the cost of this memory bound.

The server is ClickHouse 26.8.34.13 in a local Linux ARM64 Docker VM, with four
CPUs, an 8 GiB container, a 6 GiB server limit, two query threads and no swap.
The Go 1.26.11 client has two CPUs, a 2 GiB container, a 1 GiB Go memory limit
and GOGC 60, also without swap. Three repetitions share the same database and
process; merges are paused. Source and raw artifact hashes, individual samples
and query costs are in the [compact results](results/signal-rollup-2026-11-29.json).

A separate small control (20,000 findings and 1,000 resources) passes all three
alternating pairs. SQL median latency is 19 → 18 ms and maximum query memory
is 17.87 → 25.17 MB. This small latency difference is not a throughput claim;
the 7.30 MB memory increase is retained. The first candidate preallocated
16 join buckets and cost 272.68 MB on the same small corpus, so it was not
promoted. Starting with one bucket and growing as needed removes that fixed
cost and also improves the recorded dense-query result.

The small control uses the benchmark administrator with the same default
settings profile and explicit limits; the large result above uses the actual
application reader/account. Two small-control setup failures (missing SELECT
grant, then immutable XML-user grant) are retained separately from query results.

## Why these bounds

Ordered aggregation alone reduced latest-finding state but left the fully
populated enrichment join close to the query cap. A bounded grace-hash join
reduced that state, but overly small external-aggregation chunks produced enough
spill-merge buffering to exceed the same cap. The measured candidate uses 4 MiB
ordered output blocks, a 512 MiB external-aggregation threshold and a 128 MiB
join threshold, starting from one bucket and allowing the join to partition further. The 512 MiB value is an operator threshold,
not a claim that the whole query fits in 512 MiB. Full sorting merge was also
measured and rejected after a memory-limit failure.

These settings retain exact computation and trade memory for temporary IO.
They do not make memory independent of output cardinality: the returned Go map
still contains one entry per resource. They also do not bound the sum of this
query and other concurrent database work.

## Correctness and reproduction

`TestSignalsRollupLatestLifecycle` checks literal expected outputs for latest
observations, stale replay, enrichment-only updates, resolution and reappearance,
missing and orphan enrichment, duplicate and expired package membership, and
cancellation. `TestPackageSignalsFollowInventoryProducer` additionally uses the
real package-inventory producer. These small checks run with ordinary integration
tests; they do not seed the dense corpus.

For a manual dense replay, first migrate an isolated empty database. Apply the
[fixture SQL](fixtures/signal-rollup.sql) with an administrative benchmark client
and the declared resource limits. Then run the production-reader test against
that database with its normal SELECT-capable application account:

```sh
mkdir -p /tmp/signal-rollup-results
PERF_SIGNAL_ROLLUP_DENSE=1 \
PERF_SIGNAL_ROLLUP_DIR=/tmp/signal-rollup-results \
GOTOOLCHAIN=go1.26.12 GOMAXPROCS=2 GOGC=60 GOMEMLIMIT=1GiB \
go test -tags=integration ./internal/app/finding \
  -run '^TestSignalRollupDenseBudget$' -count=1 -timeout=4m
```

Set `TEST_CLICKHOUSE_URL` for that isolated database. The test writes all query
IDs and independently checks the full expected ID set and every returned field.
Export terminal records for those IDs from `system.query_log` before removing
the fixture: require exactly three successful terminals, no exceptions, and
peak query memory below 2 GiB. Retain CPU, spill, read counters and container
resource samples. Restore merges on the fixture tables before lifecycle cleanup:
`SYSTEM START MERGES findings`, `SYSTEM START MERGES finding_enrichment` and
`SYSTEM START MERGES graph_edges`. Its synchronous cleanup mutations cannot
complete while merges are disabled. These commands apply to the selected isolated
database; they must not suspend unrelated database tables.

## Remaining scope

This removes the reproduced signal-rollup failure for the recorded query
fixture. It does **not** establish that an integrated one-million-asset,
20-million-finding estate completes. Cold enrichment admission and scoring,
concurrent source reads, native graph memory, update freshness and recovery
remain separate work. No full-profile coverage is claimed.
