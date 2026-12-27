# Architecture and scaling

How Vulngraph's processes fit together, and how a deployment grows. Items marked **planned** are not built:
they are direction, tracked in the [ROADMAP](../ROADMAP.md#next) and announced in the
[CHANGELOG](../CHANGELOG.md) when they land. Everything else is available on `main` today; lanes, the
remote graph, engine replicas and S3 snapshots are listed under Unreleased and are not yet in a tagged
release.

**The guarantee:** with no new settings, every platform runs today's single-process topology: one
worker doing all the work and holding the graph. Nothing planned below changes a deployment that does
not opt in.

## The model

- **One binary, one image.** `ghcr.io/vulngraph/vulngraph` (Linux AMD64 and ARM64) runs every role; the
  command picks it: `serve`, `worker`, `migrate`, `scanner`.
- **`serve`** answers the API, the web UI and MCP. It holds no graph, so it scales horizontally.
- **`worker`** runs the background jobs from the River queue in Postgres, each kind routed to a lane
  (sync, enrich, respond, correlate, graph, cost and others; `internal/jobs/routing.go`), and holds the
  in-memory graph. By default exactly one worker runs, consuming every lane.
- **The graph engine** is the worker's `graph` role: it builds the graph from ClickHouse and is the only
  writer of its own copy. It can also run as two or more replicas, each building its own copy
  ([Replicated engine](#replicated-engine)). serve reaches it over the internal RPC (`GRAPH_RPC_URL`), and
  so can a worker that does not hold the graph ([Remote graph](#remote-graph)). When the graph is unavailable, traversal reads fall
  back to a breadth-first walk in ClickHouse; raw Cypher returns an error
  ([Architecture](architecture.md)).
- **The snapshot store** lets a restarted worker warm-load the graph instead of rebuilding it. It is a
  file on local disk (`GRAPH_SNAPSHOT_PATH`, a PVC in Helm), optionally mirrored to S3
  (`GRAPH_SNAPSHOT_S3_BUCKET`, [Graph snapshot in S3](../deploy/README.md#graph-snapshot-in-s3)). Other
  object stores (GCS) are **planned**.
- **`GRAPH_LANES`** picks which lanes a worker process consumes: `all`, `control`, `engine`, `sync`,
  `enrich`, `respond`, `reenrich_bulk`, or queue names ([Lanes](#lanes)). Unset means `all`, today's behaviour.
- **`migrate`** runs once per release, before the new processes use the schema. **`scanner`** is the
  optional isolated disk reader and already consumes only its own lane.

ClickHouse is the source of truth for inventory, findings and graph edges; Postgres holds users,
connectors and the job queue. The graph and its snapshot never need a backup: ClickHouse reproduces them.

## Lanes

`GRAPH_LANES` takes a comma-separated list of presets and queue names (`control,engine`,
`sync,enrich`). It is resolved in `internal/jobs`, so the routing guard tests see the same decisions as
the binary. Unset, blank or `all` consumes every lane, exactly as before.

| preset | queues | River leader candidate |
|---|---|---|
| `all` (default) | every queue | yes |
| `control` | every queue no other preset names: `correlate`, `reenrich`, `dangling`, `adjudicate`, `drift`, `feeds`, `maintain`, `alerts`, `claims`, `truths`, `rollup`, `cost`, `content_scan`, `disk_scan` | yes |
| `engine` | `graph` (graph rebuilds and the per-minute saved-query tick) | no |
| `sync` | `sync`, `advisories` | no |
| `enrich` | `enrich` | no |
| `respond` | `respond` | no |
| `reenrich_bulk` | `reenrich_bulk` | no |

- **`advisories`** carries the advisory refreshes and the findings they project: `refresh_osv` (and the
  prompt match a sync asks for when it writes new packages), `refresh_osv_malfeed`,
  `refresh_distro_advisories`, `refresh_vm_vuln` and `refresh_base_images`. They are long bulk-class
  passes, one at a time per process (`queueWorkerCounts` 1). They used to ride `enrich`, where a
  logic-version re-score held the enrich pool's memory and the capacity controller deferred them for
  hours. The `sync` preset takes the lane: the sync pool has memory headroom, runs no other heavy phase
  (`control` runs correlate, which would wait behind a 45-minute OSV pass), and a sync's new packages are
  what ask for the prompt OSV match. `TestAdvisoryKindsStayOffTheEnrichLane` keeps every bulk-class kind
  off `enrich`.
- **`reenrich_bulk`** carries a re-score wave: the `reenrich_batch` jobs that work the pending rows
  admitted at the wave's priorities (`enrichwork.RescorePriority`, 3, and below; the full-corpus pass of a
  logic-version bump). Change-driven enrichment (fresh changes, the never-enriched backfill, the drift
  sweep and the urgent known-exploited re-score) stays on `enrich` as `enrich_batch`. The two lanes share
  the pending table and its per-shard fresh-change reserve, and each batch job pages only its own lane's
  rows, so a fresh change never waits behind the wave for a River slot. Wave batches also count against
  their own capacity class (`rescore`), never an enrich slot. The reenrich coordinator's adaptive budget
  reads the same pending table, so it paces the wave unchanged. Run the lane on a pool of its own, or
  beside sync (`GRAPH_LANES=sync,reenrich_bulk`); never on the enrich pool.
- **Rolling out a new lane.** A binary refuses a lane name it does not know and stops at startup, so the
  image that adds a lane goes out before, or in the same rollout as, any `GRAPH_LANES` naming it. The Helm
  chart and the ECS module set the image and the lanes together; a split of your own deploys the image
  first and adds the lane after. The reverse, a new image on a configuration that names no consumer for
  a new lane, starts fine but leaves that lane's jobs waiting. For `reenrich_bulk` that is safe: the wave's
  rows wait in the pending table, fresh enrichment continues, the reenrich coordinator logs `no worker
  consumes the reenrich_bulk lane` at warning level and waits instead of abandoning the pass (it reads
  River's queue records, which every consuming process re-stamps every 10 minutes), and
  `GraphJobQueueWedged` fires for the queue. `EnrichPendingRows` counts the enrich lane alone, so the
  enrich pool never scales on a wave it cannot drain; `ReenrichBulkPendingRows` shows the wave.

- **A lane is consumed only where a worker for it is wired.** A kind whose queue is outside the lanes is
  registered rescue-only, so the process never fetches it; each queue keeps its `queueWorkerCounts`
  concurrency.
- **Only a process holding every `control` lane can lead River.** It runs the periodic schedule, the
  rescuer and the cleaner, and at boot enqueues the boot correlate sweep and the enrichment full-pass
  check. Every other process sets River's `LeaderElectionDisabled`, carries no periodic jobs, and skips
  those boot steps.
- **A process that cannot lead keeps serving without one.** It starts at once and watches for a River
  leader. When none has appeared for 10 minutes it logs `worker: degraded: no River leader` at error
  level, and again every 5 minutes while that lasts, naming `GRAPH_LANES`. It never stops for that
  reason: an engine task keeps answering graph reads, and a lane keeps draining what was queued. Until
  a `control` process runs, nothing enqueues periodic jobs or rescues stuck ones.
- **Bad values stop the worker at startup:** an unknown name, a list that names no lane, or a lane this
  process has no worker for (for example `drift` with drift analysis off).
- **The startup log** says what the process took: `worker: lanes` with `graph_lanes`, `lanes` and
  `leader_candidate`.

What can be split today: one worker on `control,engine` with the graph engine (`GRAPH_RPC_PORT`), and
any number of `sync`, `enrich`, `respond` or `reenrich_bulk` workers with `GRAPH_RPC_PORT` unset. Give those workers
`GRAPH_RPC_URL` and `GRAPH_RPC_SECRET` and they read the graph engine over the internal RPC
([Remote graph](#remote-graph)); without them they read graph context from ClickHouse, as a worker does
while its graph is down. An `engine` process without `control` stays current: every engine pulls its
rebuilds ([Replicated engine](#replicated-engine)).

`GRAPH_RESPOND_WORKERS` (1 to 16, default 1) sets how many decide jobs a worker's `respond` lane runs at once. It
changes the drain rate only; spend is bounded by the `llmusage` budget and the respond queue depth cap.

## Remote graph

A worker that does not hold the graph (`GRAPH_RPC_PORT` unset) and names one (`GRAPH_RPC_URL`, with
`GRAPH_RPC_SECRET`) reads the graph engine of the worker that does, over the same internal RPC and
secret serve uses. A worker that holds the graph keeps reading it in process, whatever else is set;
that is the default, and nothing changes for a deployment that does not split its workers. At startup
the worker logs `worker: graph engine is remote`.

- **One call per enrich page.** Before an enrich page (up to 128 findings) is fingerprinted, the worker
  sends its distinct resource ids to `POST /internal/graph/enrich-context` and gets, for each, the node
  signals (exposure, privilege-escalation count, internet hops) and the blast-radius count. Every
  fingerprint, reach and blast read of the page is answered from that reply. A supply-chain finding's
  deployment exposure, and a resource the page did not name, are one more call each.
- **One graph per page.** The reply names the engine process and its graph generation, and the engine
  reads the generation before and after answering, so a rebuild cannot land in the middle of a reply.
  A later call for the same page is pinned to that generation: once the graph has changed, the engine
  refuses it (409) instead of answering from the new graph.
- **Respond** asks `POST /internal/graph/blast-walk` for the decision's blast radius: the engine runs the
  same in-memory walk and returns its members, and the worker then checks the correlation sweep and reads
  the members' rows from ClickHouse, as it does in process.
- **Bounds.** A request carries at most 128 ids (2 KiB each) and 32 repository sets of at most 500 ids,
  in a body of at most 1 MiB; a larger request is refused with 400 or 413. A walk holds at most 500
  assets. The worker reads at most 4 MiB of a reply. The engine runs these calls in their own lane of 16
  slots per process, apart from the Cypher pool, and a page read has 2 seconds on the engine.

| when the engine | the worker |
|---|---|
| does not answer (connection refused, a timeout of 2 seconds, a 5xx other than 503) | retries once, then answers as an unavailable engine |
| answers 503 (not ready, or its lane is full) | answers as an unavailable engine at once |
| refuses a pinned call (409, the graph changed) | answers that read as an unavailable engine |
| refuses a pinned call because it is a sibling replica, not the one that read the page (409) | asks again, up to 4 tries in all, so the call reaches the replica that pinned it; if no try does, answers as an unavailable engine |
| holds no node for a resource | reads it as missing: blast radius from ClickHouse, internet reach unknown |

"An unavailable engine" means what it means in process: exposure, privilege-escalation counts, blast
radius, deployment exposure and respond's blast walk read ClickHouse, and internet reach, which has no
ClickHouse fallback, stays unknown. No failure reads as 0 or as clean. A page whose first call fails
answers every read that way without calling again, so a down engine costs a page one call.
`graph_enrich_remote_graph_fallbacks_total{reason}` counts the calls that did not answer (`unavailable`,
`busy`, `not_ready`, `generation_moved`, `other_replica`).

What stays with the graph: saved-query detections and rebuilds (the `engine` lane), and the drift sweep's
skip when the graph's signals have not changed, which a remote worker cannot see, so its drift sweep
always runs.

## Replicated engine

The graph is a disposable projection of ClickHouse, so any number of processes can each hold a copy and
none has to coordinate with another. A process holding the graph (`GRAPH_RPC_PORT` set) runs
`engineRefreshLoop`:

- **Pull, not push.** A completed full correlate sweep increments the Postgres counter
  `graph_refresh_requests.requested` (migration 00067), and a partial correlate (including a failed one,
  whose published prefix moved the load-set marker) increments `partial_requested`, instead of queueing a
  `graph_rebuild` job. Each engine polls the row every 10 seconds (±3 s) and syncs when a counter moved
  since its own last successful sync. The sync is the existing one: the load-set marker and the content
  digest decide between a full rebuild, an in-place score and signal refresh, or nothing.
- **Full requests sync at once; partial requests are debounced.** A sync wave emits about one partial a
  minute, and each sync reads the whole load set and may rebuild for minutes on the heavy graph lane, so an
  engine syncs for partials at most once per `GRAPH_PARTIAL_REFRESH_INTERVAL` (default `5m`) after its last
  sync completed, and, when another replica is live, each first waits its own random 30–60 s, so replicas'
  load-set reads do not land on ClickHouse together. A single engine (the default) skips that delay. A full
  sweep's sync covers any pending partial.
- **A replica still building is asked around.** Every RPC answer carries `X-Graph-Ready`; serve and the
  worker repeat a request once when a replica answers 503 with `X-Graph-Ready: false` (behind one address
  the next attempt usually reaches another replica), and only then read an unavailable engine.
- **A request during a build builds again.** The counter is read before a sync starts, so a request that
  lands while a build runs is still new afterwards.
- **In one process it is immediate.** Where correlate and the graph share a process (the default, all
  lanes), the request also wakes the loop at once, so a rebuild starts as soon as a sweep completes, as the
  job did. Elsewhere it waits for the next poll.
- **Failures are retried, never dropped:** 5 s doubling to 2 minutes, which an in-process wake does not cut
  short. A sync that could not read the counters (Postgres down, or the binary running before migration
  00067) backs off the same way instead of reading the load set every poll. An unreadable counter keeps the
  current graph, whose build time then ages in `GET /api/graph/status`; it never reads as current.
- **Boot, readiness and liveness.** A snapshot (local, or the S3 manifest) serves within seconds and the
  first poll catches it up; without one the build runs before the worker takes jobs.
  `/internal/graph/ready` answers 200 only once a build has completed with a graph to serve (an empty
  estate needs two matching empty builds, which any second sync proving the same empty graph confirms), and
  routing uses it. `/internal/graph/live` answers 200 while the process serves its RPC, built or not, and
  is the container health check (`/graph healthcheck worker-live`), so a long first build or an emptied
  estate never gets a replica restarted in a loop.
- **Consistency.** Replicas can be a rebuild apart. Every RPC response names the engine
  (`X-Graph-Engine`), its graph generation (`X-Graph-Generation`) and its build time (`X-Graph-Built-At`);
  serve's `GET /api/graph/status` and MCP `get_graph_stats` report the **oldest** build among the replicas
  heard from in the last 5 minutes, so a lagging replica is never hidden. An enrich page stays pinned to
  one engine's generation ([Remote graph](#remote-graph)).
- **Snapshots.** With S3 configured each replica warm-starts from the manifest and publishes after its own
  full builds. The manifest is swapped with conditional writes, so two replicas publishing at once leave
  one manifest naming a complete object, never older than a build that published.
- **Tracked resource refreshes** still use a `graph_rebuild` job, on the `graph` lane. It records a full
  request, syncs its own engine, then waits up to 15 minutes until every live replica reports (in the
  Postgres table `graph_engine_replicas`) a sync covering it. Every engine heartbeats there every 30
  seconds from boot, while it builds and while its syncs fail, so a replica counts as live until it has been
  silent for five beats (2.5 minutes: it crashed) or deregisters on a clean shutdown, which the worker waits for (at most 5 s) before it exits; a building or failing replica
  blocks the confirmation instead of dropping out. A replica that does not report in time leaves the
  refresh `unconfirmed`, never ready. With one engine (the default) the wait ends as soon as it has synced. An untracked `graph_rebuild` left in
  the queue by an older release completes as a no-op; the kind is removed in a later release.

**Sync to graph-visible latency.** A sync's changes reach the graph after the coalescer (10 s quiet, at
most a minute), the partial correlate, the partial debounce (30–60 s after the request, and at least
`GRAPH_PARTIAL_REFRESH_INTERVAL` after the engine's last sync) and the build. Before this a partial
correlate did not refresh the graph, which waited for the next full sweep (every 30 minutes).

The `engine` preset (`GRAPH_LANES=engine`) runs only the graph, its refresh loop and the `graph` lane's
light jobs (the saved-query tick, tracked refresh stages); run the other lanes on `control`, `sync`,
`enrich` and `respond` workers with `GRAPH_RPC_PORT` unset and `GRAPH_RPC_URL` naming the engines. Size an
engine-only process against the build peak (the load set plus the old and new graph during a swap), not
the node count: start at 2 vCPU / 8 GB with `GRAPH_MEMORY_MB=4096`, set `GOMEMLIMIT` to the limit minus
the measured non-Go memory minus a margin, and re-measure `memory.peak` (ADR 071).

| platform | how to run engine replicas |
|---|---|
| ECS Fargate | `engine_service_enabled = true` in [`deploy/terraform/aws-ecs`](../deploy/terraform/aws-ecs/README.md#replicated-graph-engine-optional): an `engine` service of 2 tasks replaced one at a time (min 100 / max 150), a container health check on liveness (`/internal/graph/live`), spread across availability zones, published on Service Connect as `graph-engine-internal`. ECS cannot wait for readiness, so a replacement task answers 503 with `X-Graph-Ready: false` until its first build; serve and the worker ask once more (usually reaching the other replica) before reading an unavailable engine. Without the S3 snapshot both replicas can be building at once for up to one cold build during a deploy; with it, seconds |
| Helm | `engine.enabled=true` (`engine.replicas`, default 2): a `graph-engine` Deployment with a surge-first rollout, readiness on `/internal/graph/ready` and liveness on `/internal/graph/live`, `engine.memoryMB` (default 4096), zone and node spread, and the graph services pointed at it; the worker drops the graph and its claim and may run more than one replica |
| Compose, VM | a second `graph worker` process with `GRAPH_LANES=engine` and `GRAPH_RPC_PORT`, and the worker on `control,sync,enrich,respond,reenrich_bulk` without `GRAPH_RPC_PORT` |

**Partial correlates.** A sync records the assets it changed in the Postgres table
`correlate_pending`, whichever process ran it. One coalescer, on the `control` process, turns them into
partial correlates, with the same timing as before: a check every 5 seconds, a 10-second quiet
period, and at most a minute's wait. It claims the rows and enqueues the job in one transaction, and a
Postgres lock keeps two overlapping `control` processes from draining at once. A crash, or a flush cut
off by shutdown, leaves the rows pending for the next coalescer.

**Singleton lanes.** `correlate`, `reenrich`, `dangling`, `adjudicate`, `drift`, `feeds` and `maintain`
run one job at a time across all processes, not only within one. A job on one of them first takes the
lane's lease in the Postgres table `lane_leases`, renews it every 30 seconds while it runs, and
releases it when it ends. A job whose lane another process holds snoozes for 30 seconds without
spending an attempt, so two `control` processes overlapping during a deploy never run two correlate
sweeps. A lease whose holder died expires 2 minutes after its last renewal, and the next job takes it
over. A holder that cannot renew stops its job before the lease can lapse.

**Rescue.** River rescues a job left running by a dead process after an hour. A connector sync is
rescued after 46 minutes and an enrichment batch after 11, by a check on the `control` process every
minute. Every other kind keeps River's hour.

**Shutdown.** Every lane set stops the same way: River's 20-second soft stop for in-flight jobs, then a
10-second drain. Nothing is buffered in process, so there is no final flush. The existing grace periods
(Helm 50 s, ECS `stopTimeout` 60 s) therefore fit any lane set. A sync that the shutdown cuts off
snoozes instead of failing, so a deploy or a Spot reclaim spends none of its attempts. A process that
cannot lead holds no leadership to hand over; the leader resigns on stop, and another `control` process,
if one runs, is elected within seconds. Longer per-role soft stops, and enrich batches that stop taking
units at shutdown, come with the per-role services (planned).

## Enrich reads from ClickHouse

An enrich page (up to 128 findings, ordered by id) reads ClickHouse a bounded number of times, however
many of its findings share a resource:

| read | how often | what it reads |
|---|---|---|
| hydrate | once per source on the page | the page's findings, every column scoring uses |
| privilege-escalation counts | once per page, for the resources the graph cannot answer (a package, a resource not loaded) | six narrow columns (`id`, `source`, `resource_id`, `type`, `resolved_at`, `synced_at`) of the resources' `ciem_privesc` findings |
| confirmed exposure | once per page, for the resources the graph cannot place | the resources' fresh `exposed_to_internet` edges whose `public_access` is `confirmed` (`ConfirmedExposureIDs`) |
| known-exploited flags | once per page, just before the scores are written | `finding_enrichment.known_exploited` of the page's CVE findings; never the `findings` rows |
| fleet listings | once per page, for the CVEs of its package findings that only VMs run | the open `vm_vuln` findings of those CVEs: `id`, `check_id`, `resolved_at`, two `tags` keys (`package_finding_id`, `affected_instances`) and the `finding_enrichment` score band |
| resolution recheck | once per page, for its alertable findings | whether each one's latest row is resolved (`resolved_at`), never the row |

The narrow reads replace per-finding ones: each CVE finding re-read its whole row for one flag,
each finding on a package re-read every finding on that package to count its privilege-escalation
findings (a package carries thousands of CVE findings and no `ciem_privesc` one), and each package
finding that only VMs run listed its CVE's `vm_vuln` fleet findings through the finding list, a key
read and a full hydrate (title, description, remediation, every tag) of each fleet finding. A failed
narrow read is unmeasured for the page's fingerprints and for the fleet check, and an error for the
KEV and resolution rechecks, never "none". A CVE with more than 2,000 open fleet findings is read as a
capped listing, which never carries the package finding.

Measured on one deployment before the fleet and recheck reads changed (30 minutes, about 3,120 enriched
findings a minute): the fleet listings' hydrate was 58% of all ClickHouse bytes read, about 8 a page
at 54 MB each, plus the same number of 4 MB key reads; the recheck read 37 to 73 MB a call. The page's
one fleet read is about 80 MB for 8 or 65 CVEs and about 29 MB for one; the recheck reads about 4 MB
for 30 findings.

The drift check (the enrich sweep's check that admits findings whose inputs changed) reads its
graph inputs the same way: once per slice of 128 findings, one remote graph call, one privesc count
and one confirmed-exposure read for the resources the graph cannot place (a package, a resource
pruned from the graph). An enrich page reads that exposure once too. Both used to be read once per
finding; the single-resource privesc count was the query shape that read the most bytes on
one measured deployment (see the tables below).

**Next step: enrich state in worker memory.** Designed in
[Enrich state in memory](#enrich-state-in-memory) (ADR 115); not built yet.

**Smaller `findings` granules (not done).** `findings` keeps `index_granularity` 8192. Its rows average
about 1.2 KB uncompressed, most of it `tags` (a `vm_vuln` granule's `tags` alone is about 6 MB), so a
granule holds a full 8,192 rows, and a read that the primary key and the bloom indexes narrow to a few
ids still decodes every column it selects for every row of each granule they sit in. That is now the
floor of every narrow read that touches `tags`: the page's fleet read decodes about 80 MB for 34 fleet
findings, and the page hydrate about 54 MB for 40 findings, because both land in most of `vm_vuln`'s
granules. `index_granularity` (and `index_granularity_bytes`) cannot be changed on an existing table,
so a smaller granule means a rebuild. With 1,024 rows a granule, a read of a few ids decodes about an
eighth as much; a read that lands in most granules of a source gains less.

Plan, for when it is worth a maintenance window:

1. Create `findings_g1024` from `SHOW CREATE TABLE findings` with `index_granularity = 1024` and
   everything else unchanged: the replacing engine on `synced_at`, `ORDER BY (source, id)`, the
   365-day TTL, `enable_block_offset_column`, and the `idx_resource_id`, `idx_id` and `idx_check_id`
   bloom indexes. Refuse to run if a dependent view or a pending mutation exists (as migration 00003
   does).
2. Note `T0 = now64(9)`, then `INSERT INTO findings_g1024 SELECT * FROM findings`. Syncs keep writing
   `findings` during the copy.
3. `EXCHANGE TABLES findings AND findings_g1024`. New writes go to the new table from here.
4. Carry over what was written during the copy: `INSERT INTO findings SELECT * FROM findings_g1024
   WHERE synced_at >= T0 - INTERVAL 1 MINUTE`. A row copied twice is the same `(source, id,
   synced_at)` version, which the engine and every argMax reader collapse, so the overlap is harmless.
5. Check the two tables agree (`uniqExact(id)` and `max(synced_at)` per source, read through the
   argMax form), then drop the old one.

The step to get right is 4: a write that lands in the old table after the exchange would be lost,
so the carry-over must run after every in-flight insert into the old table has finished (a
synchronous detach drains them, as in migration 00003). Until then, the bigger lever is reading
`tags` less: the fleet read needs two of its keys, and materialized columns for those two would let
it skip the map entirely.

## Enrich state in memory

**Planned** (ADR 115). Built so far: the drift check's per-page graph reads, the per-page exposure
read, one `synced_at` per row version (`TestUpsertVersionsNeverRepeat`), and the `synced_at` index
(ClickHouse migration 00015). The store itself is the next step.

**Why.** A page hydrate decodes whole 8,192-row granules of wide `findings` rows, and a page's
ids, being hashes, land in most granules of their source. So a page's bytes grow with the size of
its source, not with the size of the page. One measured deployment, 13:23 to 13:37 UTC on 2026-12-26 (after
#417), 13,284 findings scored, every read classified by its query shape:

| read | calls | GB | CPU s | MB per scored finding | CPU ms per scored finding |
|---|---|---|---|---|---|
| drift check privesc count, one resource per call (now read per slice) | 20,226 | 93.0 | 548 | 7.00 | 41.2 |
| page hydrate (`BySourceIDs`) | 926 | 51.4 | 112 | 3.87 | 8.5 |
| `ByIDs` hydrate (the page's sourceless findings and other callers) | 864 | 41.0 | 100 | 3.09 | 7.6 |
| fleet listings | 252 | 13.9 | 31 | 1.04 | 2.3 |
| peer signals | 1,025 | 9.0 | 44 | 0.67 | 3.3 |
| page privesc count | 637 | 3.1 | 20 | 0.24 | 1.5 |
| single-finding hydrate (`Get`) | 248 | 3.0 | 13 | 0.23 | 0.9 |
| **enrich path** | | **214.4** | **868** | **16.1** | **65** |

All reads in the window were 384.8 GB and 2,060 CPU seconds. Asset rows by id (83.7 GB) and
`graph_edges` reads (58.8 GB, 820 CPU seconds) run in the same minutes as enrich pages but are not
tagged, so they are left out of the enrich total.

The graph-input reads over a longer window, 13:15 to 14:15 UTC (104,201 findings scored; the per-page
reads were not deployed yet):

| read | calls | GB | CPU s | MB per scored finding | CPU ms per scored finding |
|---|---|---|---|---|---|
| privesc count, one resource per call | 62,347 | 204.4 | 1,654 | 1.96 | 15.9 |
| confirmed exposure, one resource per call (`AnyConfirmedExposure`) | 200,623 | 26.1 | 1,624 | 0.25 | 15.6 |
| other `graph_edges` reads | 82,418 | 171.0 | 1,148 | 1.64 | 11.0 |
| page privesc count | 3,064 | 17.6 | 103 | 0.17 | 1.0 |

Estimated with both per-page reads, from the measured cost of one page read (a privesc page read
averages 5.7 MB and 34 ms; one exposure read of 100 resources measured 1.6 MB and 13 ms) and one read
per 128 findings: about 490 privesc reads (2.8 GB, 17 CPU seconds) and 1,570 exposure reads (2.5 GB,
20 CPU seconds) an hour, together about 0.05 MB and 0.35 ms per scored finding instead of 2.2 MB and
31.5 ms. These are estimates until they are measured after a deploy.

One `vm_vuln` page of 52 findings from that deployment, read four ways:

| read | MB | CPU ms |
|---|---|---|
| today's hydrate (every column) | 80.6 | — |
| `id`, `max(synced_at)`, `first_detected_at` of the same ids | 2.5 | 19 |
| their `finding_enrichment` outputs | 4.1 | 13 |
| only `id` and `max(enriched_at)` of `finding_enrichment` | 4.7 | 13 |

The version read is a thirtieth of the hydrate. The `finding_enrichment` read does not get narrower
by reading fewer columns: its cost is the `id` column of the granules the page's ids land in (106,556
of the table's 133,184 rows here), so only smaller granules shrink it (below).

**What a sync writes.** Every row of one `Upsert` carries one `synced_at`, and a sync re-records
every finding it observes, changed or not: in the 15 minutes before 14:15 UTC, 81,496 of the 118,398
findings got a new row. So a finding's version changes every sync while its content seldom does, and
a projection keyed by version must follow the writes, which is what the delta refresh does.

**What it holds.** A projection, beside the graph, of the current row of every finding: keyed by
`(source, id)`, holding its version (`synced_at`) and the columns scoring reads that a narrow read
cannot cheaply return, taken from one row (`argMax(tuple(...), synced_at)`), never assembled column
by column. It never holds `first_detected_at` (a minimum over every version, which the version read
returns), the `finding_enrichment` outputs, or anything ClickHouse cannot reproduce.

**Consistency: ClickHouse names the version, the projection only supplies its content.** A page
reads, with read-own-writes as today, the version of each of its findings and their enrichment
outputs (one query per source). It asks the projection for exactly those `(source, id, synced_at)`
triples. A row is served only on an exact match; anything else (older, newer, not held, over budget,
engine down, a refusal) is a miss, and the page hydrates its misses from ClickHouse as it does
today. A finding absent from the version read is deleted, as an absent row is today. The content of
a version never changes: `Upsert` is the only writer of `findings` in production code
(`TestFindingsHaveOneVersionedWriter` checks `cmd`, `internal` and `pkg`; tests seed fixtures and
migrations move whole tables), it keeps one row per `(source, id)` in a call, and the `synced_at` it
appends never repeats for one repo, even on a clock that stands still or steps back
(`TestUpsertVersionsNeverRepeat`). The order is per `CHRepo`, and production builds one per process
(serve and the worker). When the clock steps back, versions run ahead of it by one nanosecond a
write until it catches up, and a step of more than a second is logged once: for that window a
row's `synced_at` is later than the wall clock, which only the overlaps below have to allow for.
Two processes stamping the same nanosecond for the same finding is the one case left; the
projection then serves one of the two rows, as `argMax` does. So a stale projection costs bytes, never a wrong
score, and no write path has to update it.

The options weighed:

| option | why not alone |
|---|---|
| (a) the sync write path updates the projection | syncs run in other processes, and the engines are replicas: every write would have to reach every replica, and every other writer of `findings` would need the same hook. A missed write is silent staleness |
| (b) refresh by a `synced_at` watermark | keeps the projection current, but a page cannot know it is current without asking ClickHouse |
| (c) scoring still reads the changed finding | correct, but the changed finding's wide read is the cost |

The design is (c) for correctness, reduced to the narrow version read, with (b) for the hit rate.

**Build.** Paged, never one `GROUP BY` over the table: a single whole-row read of every finding
measured 236 MB, 1.7 CPU seconds and 578 MB of ClickHouse memory for 118,398 findings (about 5.8 GB
at 10x), which breaks the rule that every ClickHouse slot's query must fit at once. The build reads
one source at a time in `(source, id)` key order, 4,096 findings a page, with
`optimize_aggregation_in_order` so the page's `LIMIT` stops the aggregation (the drift sweep's key
pages read the same way), `max_threads = 2` and the enrich read timeout. Two measured range reads:
an eighth of `vm_vuln` (3,816 findings) read 34 MB in 105 MB of memory, a sixteenth of
`supply_chain` (2,899) 59 MB in 120 MB. Pages replace rows in place, each stamped with the build's
generation; when the build ends, rows of an older generation (findings no longer in ClickHouse) are
dropped. So the build never holds two copies. A whole build runs at start, on a projection schema
change (its own version constant, as `SchemaVersion` gates the graph), and once a day to drop rows
that a purge or the TTL removed; everything else is the delta.

**Refresh.** Two delta reads, `synced_at > from`, both reading whole rows and both keeping, per
finding, the row with the newest version:

- **The watermark is ClickHouse's clock, never a row's.** `synced_at` is the writer's clock, taken
  before an `Upsert` that may take up to its write budget (`findingWriteBudget`, 5 minutes) to land,
  and a writer with a fast clock would push `max(synced_at)` past rows still in flight. Each read
  records `now64(9)` as ClickHouse answers it, and the next read starts from that minus an overlap.
  The reads use read-own-writes.
- **Tail read**, on demand: a request naming a version that is not held and is newer than the held
  one (or a finding not held at all) wakes it. Its overlap is 15 seconds: rows stamped about 2
  seconds before they landed in the measured parts. One read is in flight at a time, and the next
  waits at least 2 seconds and at least 20 times the last read's duration, so the tail read takes
  at most a twentieth of one ClickHouse slot whatever it costs.
- **Catch-up read**, every 5 minutes: overlap 6 minutes, longer than the write budget, so a row that
  landed late is held within 10 minutes. Until then it is a miss.
- **Cost.** Each read reads the rows written since `from`. A 15-minute read returned 81,496 rows and
  read 116 MB in 337 ms and 346 MB of memory, so at most about 10 reads of every written row (8 tail,
  2 catch-up) cost about 1.3 MB/s per engine today, against 59 MB/s of page hydrates. Pruning is
  measured with `EXPLAIN indexes = 1`: without an index the read has no key to prune by (no
  partition key, `ORDER BY (source, id)`); ClickHouse Cloud's automatic `minmax` statistics skip
  whole merged parts (7 of 8 parts and 18 of 34 granules read for a 15-minute window, 0 of 4 when nothing
  was written), a self-hosted server skips nothing, and a just-inserted part has no statistics.
  Migration 00015 adds a `minmax` index on `synced_at` so every server skips the granules written
  before `from`. A merge that folds fresh rows into a large part still makes its granules match, so
  the tail read's cost is the parts merged since `from`, which is why its rate is bounded by its
  duration.

**Budget and eviction.** At 10x today's estate the projection holds about 1.2 million findings (one
row each), while `findings` holds 1.2 to 1.8 rows per finding until merges collapse them (141,439 and 213,105 rows at two reads
for 118,398 findings). Measured averages per finding: `id` 32 bytes,
`resource_id` 42, `check_id` 19, `tags` 261 (6.3 keys), `title` 58, `description` 502, `remediation`
157. Each row is one packed byte slice plus its version, its generation and a map slot (about 150
bytes of overhead); the low-cardinality columns are small integers into shared tables.

| held | bytes per finding | per 100,000 findings | today (118,398) | 10x (1.2 million) |
|---|---|---|---|---|
| scoring columns without the free text | ~550 | ~55 MB | ~65 MB | ~0.65 GB |
| plus `title` and `description` of supply-chain package findings only | ~920 | ~92 MB | ~110 MB | ~1.1 GB |
| plus `title` and `description` of every finding | ~1,110 | ~111 MB | ~130 MB | ~1.3 GB |

Scoring reads `title` and `description` only for a supply-chain package's advisory platform, so only
those findings keep them. The budget is the peak: the rows, plus one build page and one delta in
decode (4,096 rows, about 5 MB, and a delta read's rows), with no second copy since builds replace in
place. It defaults to an eighth of the process's memory limit (`GOMEMLIMIT`, else the container's):
1 GiB on an 8 GB engine task (with `GRAPH_MEMORY_MB=4096` and the graph build beside it), 512 MiB on
a 4 GB single-process worker. Eviction is deterministic, never load order: findings are held in
units of one source and one leading hex digit of the id, admitted in a fixed order (digit, then
source) until the next unit would pass the budget. The same estate always holds the same findings,
and every source keeps the same share. A finding outside the held units is a miss. Today's estate
fits on either; at 10x an engine task holds about 95% of it, a single worker about half.

**RPC.** `POST /internal/graph/finding-state`, the request `{"findings": [{"source", "id",
"version"}]}`, at most 128, on the enrich-context lane with the same bounds and retries as
`enrich-context` ([Remote graph](#remote-graph)). The reply holds the matching rows and names the
engine and the projection generation. Every row is checked by its version, so a page needs no pin
across calls. A page makes one call; if it fails, the page reads every finding from ClickHouse and
does not call again. In one process (the Compose and Helm default) the store is read in process.
No new configuration.

**Enrichment outputs.** The other half of the narrow read, `finding_enrichment`, is not
projected: every enrich worker writes it, from any process, so a projection of it would bring back
the write-path problem, and a page could not know it is current without the read it would replace.
Its cost is granules, not columns (above): the table is ordered by `id`, 8,192 rows a granule, so
52 ids read 106,556 rows today and about 365,000 at 10x (about 13 MB). The table is narrow (26 MiB
for 133,184 rows), so rebuilding it with `index_granularity = 256` is cheap; then a page's ids read
at most 52 granules of 256 rows (about 13,000 rows, under 1 MB) whatever the table's size. That
rebuild follows the plan above for `findings` (copy, exchange, carry-over), with one difference that
makes it safer: a row lost in the carry-over reads as a finding not yet enriched, which the
unenriched backfill scores again, never as a clean score.

**Expected bytes.**

| | MB per scored finding, enrich path |
|---|---|
| measured, after #417 | 16.1 |
| with the drift check's and the exposure page reads (estimate) | ~9.2 |
| with the projection serving page hydrates (estimate) | ~5.6 |
| with privesc, peer and fleet reads answered from it too (estimate) | ~3.6, most of it `ByIDs` callers outside the page |

Per page at 10x: today's hydrate grows to roughly 600 MB (a page's ids land in about 28 of each
`vm_vuln` part's 38 granules, against all 4 today). With the projection: the `findings` version read
about 15 MB, the enrichment read about 13 MB, or under 1 MB once `finding_enrichment` is rebuilt
with small granules, plus the misses.

**Failure modes.**

| when | the page |
|---|---|
| the projection is building, over budget, or behind | reads its misses from ClickHouse |
| the engine is down, busy or not ready | reads every finding from ClickHouse, after one call |
| the version read fails | fails, as the hydrate does today, and retries |
| a delta read fails | keeps serving exact versions; the next read starts from the last good `from` |
| a writer's clock runs fast or slow | nothing: the watermark is ClickHouse's clock, and rows are matched by version |

Metrics: `graph_enrich_finding_state_rows_total{result, engine}` (`served`, and misses by reason:
`not_held`, `older`, `budget`, `unavailable`, `building`), and per engine
`graph_finding_state_generation{engine}`, `graph_finding_state_rows{engine}`,
`graph_finding_state_bytes{engine}` and `graph_finding_state_delta_seconds{engine, kind}`.

**What stays on ClickHouse.** The version and enrichment read, the resolution recheck before
alerting, the KEV re-read, every miss, the projection's own build and deltas, and every reader
outside enrichment.

**Remaining steps.**

1. The store, `internal/app/findingstate`: the paged build and both delta reads (in
   `internal/app/finding`), the budget and its units, generations, metrics. Not wired.
2. The page reads through it in process, with tests: the latest version wins, a sync update is
   served to the next page (or read from ClickHouse until refreshed), a version mismatch and a miss
   read ClickHouse, a failed version read fails the page; and guard mutations for each.
3. The RPC and the remote client, with the replica, busy, not-ready and skip-after-failure cases.
4. `finding_enrichment` with small granules.
5. Privesc counts, peer signals and fleet listings answered from the projection.

## Logic re-scores are budgeted

Each stored enrichment output has its own logic version ([ADR 116](adr/116-per-field-logic-versions.md)):
a fix appends a bump to the field whose computation changed (`enrichcache.Fields`), scoped to the
sources, check ids or types it can move. A bump changes the change-gate fingerprint of only the findings
in its scope, so only they are due a re-score under the new logic, and a field only a backfill fills
(`dependents_read`) changes no fingerprint at all. The global `enrichcache.LogicVersion` is frozen at
`v38`, the baseline of every field. Only one
producer does that work: the re-enrichment pass on the `reenrich` lane, one round every 5 minutes. The
drift sweep leaves a finding whose fingerprint missed only because the version moved (its inputs, the
context fingerprint, are unchanged, and it is inside the `ENRICH_MAX_AGE` backstop) to the pass, and
still admits everything whose inputs moved. A finding a sync changes, a correlate invalidates or the
backstop reaches is scored under the new logic as part of that work, at the rate those produce it
anyway.

What ran before: the drift sweep admitted every logic-stale finding. On that deployment the v36 bump
(about 11:42 UTC on 2026-12-26) re-scored about 97,000 distinct findings in two hours, peaking at
2,585 a minute (12:00 to 12:10) with enrichment at about 3,120 findings a minute and ClickHouse at about
2.3 of 4 cores. The pass itself admitted 1,150 a round, about 17,000 of them. Change-driven findings
from CloudTrail-triggered syncs waited 4 to 10 minutes between being recorded and being scored at the
peak, against under a minute once it passed. Earlier that day the passes for v31 and v32 had skipped
every round for hours on a pending backlog over the pass's 8,000 ceiling: the pass was never what drove
a wave.

**Rate.** Each round chooses its budget. It runs at the ceiling, `REENRICH_FINDINGS_PER_MINUTE_MAX`
(default 1,000), while change-driven work is idle: fewer than 1,000 pending rows at the default
priority (fresh changes and backfill) and the oldest of them waiting under a minute. Otherwise, and
whenever that backlog is unread or cannot be measured (River mode), it runs at the floor,
`REENRICH_FINDINGS_PER_MINUTE` (default 230). Both are 1 to 1,500 ([Configuration](configuration.md)). At
the ceiling a 250,000-finding stale set takes about 4 hours; at the floor about 18. A severity-raising
fix therefore reaches an idle estate in hours, and a busy one never pays for it in change latency.

**Order.** A pass walks, each walk falling through to the next in the same round when it is empty:

1. the known-exploited findings behind the pass's cutoff;
2. the hot scope, `enrichcache.LogicVersionHotScope()`: the sources and check ids of the newest scoped
   bump of each re-scored field. It only orders the pass;
3. the stale findings whose stored (old-logic) verdict is in the `page` band, then `high`;
4. every finding the cache records a re-score is due for (`enrich_cache.field_versions` against the
   bumps, by id), never the findings no bump reached;
5. any finding still due (a pod on the old binary during a rolling deploy);
6. once nothing needs a re-score, each backfilled field's due rows, filled in place at the same rate
   without a re-score; a row whose checked column moved is admitted for a re-score instead.

The first three walks are small and the most likely to change, so they are admitted at the drift
priority even while the pending backlog is at 8,000 or more; the corpus walk skips a round there and
is admitted one priority lower. Every walk still waits behind fresh changes: River runs a higher
priority first, a pending shard serves its rows by priority, and routine work may fill a shard only to
three quarters (`enrichwork.shardLimits`).

**Worst case.** The pass is not the only bound: the `ENRICH_MAX_AGE` backstop re-scores every finding
within its age anyway, under the deployed logic. So the longest a finding serves an older logic's
verdict is the shorter of the pass and `ENRICH_MAX_AGE` (24 hours by default). The worker warns at
startup when `ENRICH_MAX_AGE` is over 48 hours. Every 6 hours the `reenrich_trigger` job finishes what
a pass left, without waiting for the next boot. It never starts a whole-corpus pass (only the boot
trigger does, once per version): with no pass running and the version's pass not recorded complete,
it records completion when no finding is on an older version, and otherwise walks only those findings,
at most 4 times per version (counted in `enrich_logic_version`, migration 00069), then logs a warning
and leaves the rest to the backstop. The boot trigger and the periodic one insert with the same
statement, which takes no lock: two landing in the same instant could both start a chain. The lane
runs one round at a time, so the cost is a second chain sharing it until one converges.

**Progress.** Every productive round logs `reenrich: round enqueued` with `phase`,
`budget_per_minute` and `budget_reason` (`idle`, `change_work_waiting`, `unread`, `unmeasured`), the
floor and ceiling, `stale` (findings still on an older version) and `eta_minutes`. `eta_minutes` is a
lower bound: the stale count at the ceiling, as if no change work waited. `graph_enrich_stale_logic_findings`
and `graph_reenrich_admitted_total` carry the same on `/metrics`, and `stale_logic` in
`GET /api/findings/summary` (and the `get_findings_summary` MCP tool) counts them. Per finding,
`GET /api/findings/{id}` and the `get_finding_context` MCP tool carry `score_logic_version` and
`score_logic_stale`: a finding the pass has not reached keeps its old verdict and says so. Both are
absent for a finding never scored, and `score_logic_known` false means the version was not read; neither
reads as current. A failed count
is logged as unknown and the gauge goes absent.

**Next: scoped invalidation (not built).** The hot scope orders the pass, but a bump still marks every
finding stale because the version is one string hashed into every fingerprint. Invalidating only the
declared scope would need a version per scope in the fingerprint and in `enrich_cache` (the stored
version becomes a set, and `stale_logic` counts per scope), and a review rule that a declared scope
really covers every finding the change can move. A scope too narrow would then leave findings on the
old logic reading as current, so this waits until the adaptive pass is too slow in practice.

## Layouts

These are process layouts, not estate sizes: no estate size has been measured to need one or the other.

| layout | shape | status |
|---|---|---|
| **One process** | One worker running all lanes (`GRAPH_LANES` unset). Compose, one VM, or the Helm and ECS defaults. | available |
| **Replicated engine** | Two or more `engine` processes, each with its own copy of the graph (optionally warm-started from an S3 snapshot), beside a worker on `control,sync,enrich,respond`. With Helm's readiness-gated rollout a worker or engine restart causes no graph outage; on ECS that needs the S3 snapshot, since without it both replicas can be building at once during a deploy. | on `main` ([Replicated engine](#replicated-engine)) |
| **Split pools** | One `control` process, `engine` replicas, and separate `sync`, `enrich` and `respond` processes, each the same image with its own `GRAPH_LANES`. | on `main` as processes you run yourself ([Lanes](#lanes)); no Helm or ECS service per pool |
| **Autoscaled pools** | The split layout with `sync`, `enrich` and `respond` pools scaled on queue age, and sync work split per account. | planned |

**What sizes a process.** Container CPU and memory limits (the worker derives `GOMEMLIMIT` from its
limit, [ADR 071](adr/071-worker-memory-budget.md)); `GRAPH_MEMORY_MB`, the graph's budget in the process
that holds it (default 1280; `engine.memoryMB` and `engine_graph_memory_mb` default to 4096 on engine
replicas); `GRAPH_RESPOND_WORKERS` (1 to 16, default 1) for the `respond` lane; `CH_MAX_CONCURRENT` (default
8) for each process's ClickHouse query slots; and the number of processes per lane. Each queue's
concurrency per process is fixed in `queueWorkerCounts` (`internal/jobs/routing.go`), for example 20 sync
and 10 enrich slots, which [worker admission](worker-capacity.md) lowers under memory or CPU pressure.

**Where capacity runs out.** ClickHouse does most of the heavy work; no ranking of which component runs out
first has been measured. When you give it more CPU and memory, raise `clickhouse.tuning` with it ([Sizing](../deploy/README.md#sizing)). Scale the `sync`,
`enrich` and `respond` processes by queue age (`QueueOldestAvailableSeconds`,
[Queue metrics for autoscaling](../deploy/README.md#queue-metrics-for-autoscaling)), not by CPU. Size an
engine against its build peak (the load set plus the old and new graph during a swap), not its node count.

**One measurement, not a requirement.** On one deployment, during a logic-version re-score (peaking at 2,585 a minute), enrichment ran at about 3,120 findings a minute with ClickHouse using about 2.3 of its 4 cores
([Logic re-scores are budgeted](#logic-re-scores-are-budgeted)). That is one estate on one day; the
synthetic benchmarks are in [Sizing and benchmark evidence](performance/sizing.md).

In the one-process layout, grow by giving the worker more CPU and memory and by sizing ClickHouse
([Worker capacity and backpressure](worker-capacity.md)). A worker restart then means a short graph outage,
covered by the ClickHouse fallback for traversals, while the new worker loads its snapshot or rebuilds.

## Per platform

### Docker Compose

Available: the one-process layout on one host, all lanes in the `worker` service, the snapshot on a named volume.
For evaluation; see [`deploy/docker-compose`](../deploy/docker-compose/README.md).

### EC2 or another VM

Available: the one-process layout, running the image with Compose (as above, with external datastores) or as
systemd units, one per process (`graph serve`, `graph worker`, a `graph migrate` run before each upgrade).
Keep exactly one worker holding the control lanes and the graph.

Available: extra `graph worker` processes on `sync`, `enrich`, `respond` or `reenrich_bulk` beside one worker on
`control,engine` ([Lanes](#lanes)), reading its graph over the internal RPC when they set
`GRAPH_RPC_URL` ([Remote graph](#remote-graph)).

Planned: a separate Auto Scaling group per role (`engine`, then `sync`, `enrich` and `respond` pools),
each instance setting `GRAPH_LANES`, with snapshots in S3.

### AWS ECS Fargate

Available: the one-process layout from [`deploy/terraform/aws-ecs`](../deploy/terraform/aws-ecs/README.md):
serve behind an ALB, one worker service reached through Service Connect, a one-off migrate task, and an
optional private S3 snapshot bucket, which only the `engine` service below uses.

Available: the queue-age signal to scale on, published by the worker to CloudWatch when
`QUEUE_METRICS_CLOUDWATCH_NAMESPACE` is set ([Queue metrics for autoscaling](../deploy/README.md#queue-metrics-for-autoscaling)).

Available: an `engine` service of graph replicas (`engine_service_enabled`), with S3 snapshots
([Replicated engine](#replicated-engine)).

Planned: an ECS service per remaining role, all on Service Connect; worker pools autoscaled on
that queue age; Fargate Spot for the pools that can be interrupted (`sync`, `enrich`), never for `graph`.

A deployment that already splits the worker into per-role services gives each a `GRAPH_LANES`: the
`sync` service takes the `advisories` lane with its preset, and the re-score wave (`reenrich_bulk`)
needs a service of its own or `GRAPH_LANES=sync,reenrich_bulk` on the sync service. A service of its
own keeps a wave's CPU off syncs; beside sync costs nothing more but shares the sync tasks' CPU while a
wave runs. Never add it to the enrich service: that is the pool it is split off from.

### EKS or another Kubernetes cluster (Helm)

Available: the one-process layout from [the Helm chart](../deploy/README.md): a serve Deployment that
scales, one worker Deployment (the chart refuses more while the worker holds the graph), the snapshot on a
PVC, and the optional scanner Deployment.

Available: `engine.enabled` adds a `graph-engine` Deployment of graph replicas behind the graph Services
([Replicated engine](#replicated-engine)); the worker replicas then all run `control,sync,enrich,respond`,
and S3 snapshots need `GRAPH_SNAPSHOT_S3_BUCKET` in `engine.extraEnv`.

Planned: a Deployment per remaining role; snapshots in GCS; pools scaled
by an HPA or KEDA on queue depth or age.

See [Choosing a deployment](deployment-options.md) for prerequisites, upgrades and image verification on
each platform.
