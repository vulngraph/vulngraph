# Workload inventory and fixed budgets

Tracking: [#19](https://github.com/vulngraph/vulngraph/issues/19),
[spec](../specs/performance-assurance.md), [15-item worklist](../performance-assurance.md).

`workloads.json` revision `2026-11-28.1` fixes the initial denominator: **290
families, weight 1,090, including 113 critical families**. Every family has exact
entry memberships, an accountable task owner, risk rationale, scenario classes,
budget class, status and next action. Helpers share a family; materially different
filters, graph fallback, snapshots and mixed-load recovery are separate families.
GitHub App/workflow and async SBOM modules are included in the reconciled inventory.
Their synthetic fixture results are supporting evidence, not accepted full-profile credit.

```sh
GOTOOLCHAIN=go1.26.12 go run ./cmd/perf-inventory -check
GOTOOLCHAIN=go1.26.12 go test ./internal/perfassurance
# Inspect the discovered entry points without assigning them to a family:
go run ./cmd/perf-inventory
```

The root unit suite checks exact membership against HTTP registrations, OpenAPI
paths, MCP tools, collector registration, all collector service modules, named
correlation rules/enrichment sources, workers, job kinds, schedules, browser
route components, migrations (including Go migrations), and application,
scanner/feed, check, storage and startup modules. Module enumeration complements
registrations for direct-call service families. OpenAPI's existing route/operation
contract guard remains authoritative for HTTP-contract parity. Browser component
inventory includes Settings sub-pages, not just top-level routes.

A new or removed entry fails reconciliation until a reviewer assigns it. The
checker does not auto-assign it to an existing family or infer coverage from file
presence. Dynamic unsupported registrations fail closed. Existing-file changes,
configuration, schema/dependency changes and runtime/browser journeys still need
human applicability review; static enumeration is not a proof of execution.

**Current correlation path:** PR #36 replaced the general 600,000-relevant-asset
refusal with the production [bounded correlator](../specs/bounded-correlation.md).
Older reports below describe the materialized reader at the time of measurement;
that historical row cap is not the current production limit. The current path uses
explicit byte and temporary-storage budgets.

## Shipped improvements and remaining acceptance

Resource admission and its limits are described in
[worker capacity](../worker-capacity.md). Correct durable deferral is separate
from proving that a particular corpus completes within its freshness budget.

The dated reports retain the queries, failures and limits that existed when each
run was recorded. Use this table for current implementation status.

| Area | Shipped and measured | Still to establish |
| --- | --- | --- |
| Inventory pages | [Version-key hydration](../specs/asset-derived-state.md#inventory-page-costs) preserves effective risk/drift and passes the measured 100k page budgets. | Selective-read amplification and sustained full-profile HTTP/browser costs. |
| Findings and large joins | [Latest-row query rewrite](large-join-measurements.md); [5m-finding/100m-membership catch-up](catchup-capacity.md) passes the recorded larger database configuration. | Sustained mixed-pipeline capacity at that corpus size; the short database runs are not a whole-estate guarantee. |
| Graph source reads | [Projected asset fields](graph-projection-measurements.md) and [bounded critical-edge aggregation/input blocks](critical-edge-measurements.md) reduce measured memory and allocation costs. | Dense/high-fanout native builds, retained old/new graphs, aged recovery and complete resource budgets. |
| Graph finding signals | [Bounded signal aggregation and join](signal-rollup.md) completes three exact reads of 20m fully enriched findings with the same 2 GiB query cap and an explicit 60-second background deadline. | Cold production scoring, concurrent graph source reads, spill IO and complete dense-estate freshness. |
| Native graph scoring | [Final-score COPY and reusable traversal buffers](native-risk-loading.md) reduce measured fresh-build and score-refresh costs at up to one million nodes. | Source SQL, snapshot-write cost, concurrent readers/ingestion and sustained resource/freshness profiles remain separate measurements. |
| Sync history reads | [Bounded native ID batches](sync-history.md) reduce timestamp-history queries and measured 100k unchanged-sync time. | Observation/edge write amplification, provider transport, concurrent connectors and downstream freshness remain separate costs. |
| Correlation | [Bounded source/context/output replay](../specs/bounded-correlation.md) is the production default; the former 600k row refusal is a historical control. | All populated rule families, per-rule context exhaustion, RAM-only and multi-replica capacity. |
| Enrichment | [Durable sweep progress and continuation](../specs/enrichment-sweep-progress.md) fix cached-prefix starvation and idle gaps. The later million-asset cohort verifies every expected static severity factor. | Every graph-dependent scoring input, sustained backlog and failure recovery. |
| Worker admission | [Shared capacity control](../worker-capacity.md) admits collection before Result allocation, coordinates heavy phases and durably defers pressure. The 5k lifecycle replay passes; the 4-GiB million-target diagnostic stays alive but cannot complete graph replacement. | Single-operation allocation bounds, completed no-swap capacity, sustained freshness and cluster-wide admission. Survival does not establish a capacity pass. |
| Observation and lifecycle correctness | [Derived state](../specs/asset-derived-state.md) prevents stale whole-asset rewrites; proof-aware traversal excludes confirmed-deleted endpoints. | Coherent generations across source tables and broader partial-source/recovery scenarios. |
| Mixed execution | One [million-asset cohort](../specs/bounded-correlation.md#integrated-validation-and-limits) completes six waves with native COPY/BFS, real queues and periodic enrichment. | No-swap sizing, temporary-volume enforcement, aged/multi-replica recovery, a 24-hour soak and the combined huge-corpus workload. |

See [sizing](sizing.md) for the actual measured resource configurations and
tradeoffs. Measurements recorded before [ADR 101](../adr/101-native-graph-engine.md) ran on
the former cgo graph engine; their graph-phase numbers (COPY, native buffer pool) describe
that engine, not the current in-process Go one.

## Profiles and acceptance

`profiles.json` revision `2026-11-27.1` records **engineering targets before new
measurement**, not measured capacity or provisioning advice. Each family requires
small/target/stress on native Linux AMD64 and Linux ARM64 separately. The profiles
fix counts, skew and wide payloads, change/arrival rates, seeded storage age,
process/container limits, total host limits and storage IOPS/throughput. Record
actual CPU model, kernel, storage, database image digests, Go/native-library
versions and enforcement settings. Unenforced or undisclosed hardware limits
cannot establish a profile pass. Local macOS results are exploratory evidence.

| Profile | Assets | Findings | Stored package memberships | HTTP arrivals/s | Enrichment arrivals/s | p95 / p99 reads | Change freshness / full recovery |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| small | 10,000 | 10,000 | 200,000 | 5 | 20 | 500 / 1,500 ms | 15 / 30 min |
| target | 100,000 | 1,000,000 | 20,000,000 | 20 | 100 | 1,500 / 3,000 ms | 30 / 60 min |
| stress | 1,000,000 | 5,000,000 | 100,000,000 | 80 | 400 | 5,000 / 10,000 ms | 60 / 120 min |

Freshness begins at admission; provider polling lag must also be reported. The
higher stress latencies are a declared degradation envelope, not a target-profile
pass. Every run includes zero lost work and zero correctness mismatches, bounded
queue age and whole-server resource budgets. Source/provider timeout/error
scenarios must expose unknown/partial state rather than fabricate successful data.

Scenario classes expand into required named scenarios. Record applicability of
each dimension for each family: a scenario that cannot apply needs an explicit
reviewed rationale, never a silent skip. Synthetic and live-provider connector
scenarios are distinct; mock evidence cannot pass the live scenario. Provider
calls or provisioning require appropriate authorization separately. External
input/network/token ceilings supplement rather than replace per-provider limits.

Existing three-repeat benchmarks inform these targets (especially the small
freshness/recovery envelope), but use different data/arrival/hardware scopes.
Their values are not transplanted into this ledger. A failed target remains a
failure; changing a profile requires a versioned rationale and reevaluation, not
editing a limit to make a candidate pass.

Inventory query experiments add a <=2-query/100-row page budget and seek at least
25% lower wide-fixture read bytes and peak query memory for a rewrite. Dashboard
rewrites must reduce a measured cost without increasing cumulative read bytes or
peak query memory. Results, cursors, totals and liveness must remain exact. Query
plans determine whether a narrow selection helps; the worklist is not evidence
that every existing FINAL is slow.

## Query regression checks

`scripts/benchmark-queries.sh smoke <fresh-output>` runs on both native PR
architectures in the required pipeline check. It applies real migrations to
isolated stores, checks exact results and independent inventory IDs/metadata and
dashboard totals, retains EXPLAIN and query-log costs, and verifies that a real
wide `groupArray` regression exceeds the memory guard. No timing gate is used. The manually dispatched native trend workflow adds three fresh
100k query datasets with three retained inventory versions and the explicitly opt-in
`buffers` experiment, retaining known production-baseline budget violations. These seeded versions
do not substitute for a 24-hour mixed soak.

The fixture cost ceilings, fixed after the initial small baseline and before
larger measurements, are: inventory <=1 query, <=5 physical row passes,
<=20,000 read bytes per physical row, and <=32 MiB + 512 bytes per logical row
peak query memory. Dashboard <=1 query, <=30 finding-row equivalents read,
<=1,024 bytes per finding and <=32 MiB + 2,048 bytes per finding peak query
memory (the fixture includes ten enrichment rows per finding). These are cheap
fixture guards, not whole-server or deployment-profile acceptance. Deliberate
query-count/read-row/read-byte/memory mutations also pin each budget dimension.

Use `small`, `target` or `stress` for 10k/100k/1m query fixtures; these names select
only the query dataset, not every dimension in the full deployment profile.
`PERF_QUERY_VERSIONS=3` seeds retained versions with merges paused; this is seeded
history, not elapsed aging. `PERF_QUERY_EXPERIMENT=keys` replays the rejected
key-selection/argMax experiment; `buffers` replays the rejected default-cap
experiment. Those initial experiments did not change production settings; later query/source
improvements are recorded in the linked reports. Failed runs remain in their output directories.
See [initial query evidence and decisions](query-measurements.md) and
[large current-state join measurements](large-join-measurements.md).

## Evidence ledger — 2026-11-27

**Accepted coverage: 0 / 1,090 (0%) in each of the six profile/architecture
combinations. Critical passing families: 0 / 113.** These figures describe
accepted evidence under the new inventory, not an assertion that existing
functions are broken. The baseline review in the worklist remains supporting
partial evidence. No family yet passes every required scenario on these profiles.

Reconciliation has no performance numerator: `-check` validates scope/budget
references and rejects a manifest-only `covered` claim. Reviewed evidence reports
must name the inventory/profile revision, scenario decisions, native architecture,
source/schema/dependency identities, independent readback and retained artifact
locations before coverage can change. A material change invalidates affected
acceptance until reviewed. Raw results stay outside the source tree; compact sanitized summaries may be tracked.

Remaining work includes completing scenario coverage beyond the measured query comparisons, HTTP/MCP/browser
traffic, all provider service paths and external processors, aged storage,
complete backlogs/outages, controlled native repeats and the complete 24-hour
mixed target soak. Unit checks and short local measurements do not close those
families. PERF-15 requires a fresh independent replay of every critical family.


## GitHub collector evidence

Populated 100/1k/10k synthetic App/workflow fixtures retain exact 6N+6 assets (one `github_org`) and
7N+2 collected edges. Per-repository read reuse reduced requests from
813/8,049/80,409 to 313/3,049/30,409 under the historical synchronous SBOM protocol.
The supported async SBOM protocol has separate request costs: at 10k repositories,
ready reports required 40,409 API requests plus 10,000 downloads, and one pending poll
per report raised the total from 50,409 to 60,409, before GitHub posture stage 3. Stage 3
adds N requests plus N/100 GraphQL batches: +10,100 at 10k (extrapolated from the measured
1k delta), giving 50,509 API requests plus 10,000 downloads, and 60,509 + 10,000 with a
pending poll per report. Native graph replay and integration
checks passed for these changes. These are synthetic results, not live-provider
throughput, quota or full-profile acceptance. GitHub posture stage 3 adds one request per repository for secret scanning settings (off with `repo_security_settings: off`) and a GraphQL query of 1,000 requested nodes per 100 repositories (about 1 point by GitHub's documented formula, a static estimate to confirm with `rateLimit { cost }`); the fixture ceilings become 7N+200 and 8N+200. Those N requests run before the CODEOWNERS, workflow and SBOM reads, so on a tight primary rate limit they spend the budget those reads would have used. The optional organization reads (settings, Actions secrets, fine-grained tokens) add a per-organization constant, 5 requests in the fixture and 323 at most, not a per-repository cost, on top of the stage 3 requests. See the measured records in
[App/workflow visibility](../specs/github-app-workflow-visibility.md) and
[async SBOM reports](../specs/github-async-sbom-reports.md).

`TestSweepCost` (`internal/collect/github/sweep_cost_test.go`) pins the per-repository cost of a sweep
against a fixture that answers ETags, 304s and the heads and blob GraphQL queries the way GitHub does. A cold
sweep charges each repository one tree listing, no file request (its files come in one GraphQL batch of up to
50) and the SBOM generate and poll; an unchanged sweep charges no tree, file, SBOM or settings request per
repository (one heads query per 100 repositories names the trees, stored derivations and SBOMs serve the
rows, and the settings GET comes back 304); a sweep after one push charges that repository alone. Each
assertion fails with the conditional request, the heads lookup or the batched file read removed
(`internal/guardmutation`). These are fixture request counts, not live-provider latency.

The exact-entry guard continues to reconcile these modules and their workload ownership.
Keep App grants, workflow declarations and SBOM protocol scenarios distinct when their
pagination, request costs, membership or fan-out differ.

[Correlation and graph source measurements](source-read-measurements.md) record
query-memory improvements, selective latency tradeoffs and bounded invalidation admission.
Its legacy materialized-reader refusal is historical; the current production path is
[bounded correlation](../specs/bounded-correlation.md), with explicit context/index/output
budgets and scoped million-asset evidence. Neither report establishes full-profile coverage.

[Critical-edge source measurements](critical-edge-measurements.md) record bounded
ordered aggregation, exact version/property checks and the smaller-input tradeoff.

### LocalStack connector sync and GitHub packages

Run this opt-in integration check on a machine with Docker, AWS CLI, Go and Helm. The runner
creates fresh Postgres and ClickHouse stores and a private LocalStack 4.8
container for Route 53 and EC2. A pinned Moto sidecar serves the ECS APIs on
the same private network. The AWS CLI uses fixture credentials
and an explicit loopback endpoint.

```sh
PERF_LINUX_GO_CACHE=/tmp/vg-localstack-go-cache \
PERF_ENVELOPE_TEST='^TestLocalStackPackageSync$' \
  bash scripts/benchmark-connector-envelope.sh smoke /tmp/vg-localstack-sync
```

Choose a fresh output directory. Two live AWS listings exercise the initial
and unchanged sync paths. The repeatable inventory includes the following resources.

- 1,000 EC2 instances split between two instance types, subnets and security groups. The check reads back every provisioned instance ID and its security-group, subnet and VPC edges.
- 1,000 EBS volumes and 3,000 DNS A records with hosted-zone edges.
- Two ECS clusters, eight services and eight container definitions. The test verifies cluster membership on each service and each service-to-container edge. Desired count is zero, so no container images are pulled or tasks executed.

The check compares public and VPC-only SSH
ingress, changes the public rule in LocalStack, and checks the finding's
resolution on a third sync.

Two local HTTPS GitHub SBOM responses supply packages for a vulnerable
repository and a clean control. The test replays the collected inventory
through the GitHub sync worker, verifies both repository dependency edges,
and dispatches the OSV worker against a synthetic advisory server. It checks
the affected package, its clean counterpart, and that an immediate second
dispatch makes zero additional advisory batch requests. After SSH remediation, the test submits a full correlation job to River. Its
completion enqueues the graph rebuild. The first graph timer stops after Cypher reads
verify the 1,000 collected instance-to-security-group links and the 1,000
independently derived group memberships. The logs report each sync, correlation,
rebuild, and first-sync-to-verified-graph elapsed time.

After first graph publication the test starts the River enrichment and feed
queues. It drains the queued finding jobs and backfill, verifies every open
finding has a persisted score band, refreshes the graph and repeats the
membership query. The second timer includes this work. Scoring uses base
severity, KEV and exposure type. External feeds, model calls and notifications
are disabled.

Sync and OSV workers are invoked directly. The first timer includes the unchanged syncs, local advisory
lookup, remediation sync and test reads. Setup, migrations and compilation are
timed separately by the runner. Moto does not implement an unfiltered
DescribeCapacityProviders request in this image. The AWS collector flags the
listing as partial and skips absence-based retirement. This fixture exercises
update and finding resolution. It does not measure deletion, live provider quotas or the wait for a scheduled full sweep.
