# Native graph scoring and loading

> Measured on the former cgo graph engine, before [ADR 101](../adr/101-native-graph-engine.md)
> replaced it with an in-process Go engine. "Native" here means that engine: COPY, its buffer
> pool and its native writes no longer exist. The BFS changes still apply.

Fresh graph builds compute risk scores before COPY and load the final values with
the nodes. They no longer COPY base scores and then issue a second native write
for every boosted node. Snapshot restoration uses the same path. Score-only
refreshes still update the existing graph in place.

The risk calculation is unchanged: registry directions and weights, deterministic
neighbor ordering, four levels, twenty visited nodes and the thirty-point boost
cap. Eight fixed workers reuse private traversal buffers. Adjacency capacity is
based on node count as well as edge count, avoiding an oversized initial map for
dense graphs. This is bounded risk propagation, not an exhaustive attack-path
search or a shortest-path guarantee.

## Measured before and after

Each row contains three repetitions per variant in a local Linux ARM64 Docker VM, Go
1.26.11, one worker CPU, a 4 GiB worker container with swap disabled, GOGC 60 and
the production memory governor's 1.75 GiB Go limit. The native buffer pool is
1,280 MiB and COPY uses two threads. Inputs are synthetic IAM-role cycles with
one `can_assume` edge per node. All persisted scores and relationship counts are
checked after each operation.

| Operation | Nodes / edges | Median before | Median after | Maximum Go allocations before / after |
| --- | ---: | ---: | ---: | ---: |
| Fresh native build | 100,000 / 100,000 | 1.034 s | 0.567 s | 399.4 / 182.1 MB |
| Fresh native build | 1,000,000 / 1,000,000 | 13.418 s | 10.514 s | 4,567.1 / 2,337.5 MB |
| Score-only refresh | 1,000,000 / 1,000,000 | 10.687 s | 7.399 s | 2,995.4 / 1,358.7 MB |

Allocations mean the Go `TotalAlloc` increase during one operation. They are not
live heap, process RSS, native memory or whole-system memory. Each variant runs
in its own process. Fresh builds use a new native database each repetition;
refreshes share an untimed initial build, then change at most 1,000 base scores
per operation. Refresh controls share the final-score COPY warmup so the measured
comparison isolates the shared BFS implementation on the actual refresh path.

[Compact results and artifact hashes](results/native-risk-loading-2026-11-28.json)
include the successful and rejected variants. The original million-node build
spent a median 2.958 seconds computing boosts and 4.507 seconds in the subsequent
score-write stage. Reusing traversal buffers alone reduced allocations but made
the full million-node build slower: 13.418 to 14.344 seconds. It was not accepted
as a full-build speed improvement. Increasing adjacency-map capacity did not
restore computation time and was also rejected. Removing the redundant native
writes is part of the measured final change.

## Correctness boundaries

- COPY overrides only columns that hold asset risk. Package scores remain
  finding severity. Source assets, their base-score digest and persisted snapshot
  observations remain unchanged; a warm start cannot apply the boost twice.
- Duplicate IDs retain the loader's first-occurrence behavior. Internet and
  wildcard-secret sentinels preserve the prior writer's first risk-bearing label,
  including duplicate IDs that first appear as packages. Absent or unboosted
  sentinels keep their existing zero-score behavior.
- An incomplete BFS or failed COPY returns before publishing the replacement,
  storing its scores or latching its digest. COPY checks cancellation at load
  completion; this does not make native COPY instantly interruptible. Tests
  exercise post-node-COPY cancellation, real staging failures,
  retry, cancellation, snapshot loading, no-op sweeps and score refreshes.
- Native sentinel tests compare the previous writer against the new loader.
  The large full-build measurements precede that focused sentinel correction;
  those role-cycle fixtures contain no supplied sentinel IDs. The final sentinel
  cases are checked separately rather than credited to that large fixture.

The allocation guard rejects constructing traversal scratch for each node.
Deliberate regressions that omit final scores or reset boosted sentinel scores
also fail their native correctness tests. CI uses these deterministic guards,
not a shared-runner wall-clock threshold.

## Reproduction and remaining measurements

Use an isolated local resource slot. The commands create their own databases and
retain image/configuration, runtime-governor readback, exact source patch and raw
results. `target` supplies 100,000 nodes; `million` supplies 1,000,000.

```sh
PERF_ENVELOPE_PACKAGE=./internal/app/graphstore \
PERF_ENVELOPE_TEST='^TestNativeRiskPropagationCosts$' \
PERF_ENVELOPE_SWAP=disabled \
bash scripts/benchmark-connector-envelope.sh million /tmp/native-risk-build

PERF_ENVELOPE_PACKAGE=./internal/app/graphstore \
PERF_ENVELOPE_TEST='^TestNativeRiskRefreshCosts$' \
PERF_ENVELOPE_SWAP=disabled \
bash scripts/benchmark-connector-envelope.sh million /tmp/native-risk-refresh
```

Use fresh output directories. For an earlier revision, carry the same two
measurement test files (`bfs_cost_test.go`, `bfs_cost_integration_test.go`) and the
runner's graphstore package allowance into the comparison checkout; keep its
production implementation unchanged. The refresh experiment here instead swaps
only the computation implementation while holding its untimed setup constant.

This is component evidence for `graph.refresh`. Source stubs exclude ClickHouse
inventory queries and correlation; the timed service has no snapshot output path.
Snapshot serialization, concurrent ingestion and reader contention are not measured. It does not establish estate sizing, native AMD64 performance,
all-family correlation, sustained freshness, recovery or the combined large
findings/membership workload. PERF-05/11 and full-profile coverage remain open.
The `bfs` phase now means computation before COPY; historically it also included
native score writes. Compare whole-operation time across that boundary.
