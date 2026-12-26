# Architecture and scaling

How Vulngraph's processes fit together, and how a deployment grows. Items marked **planned** are not in a
release yet: they are direction, tracked in the [ROADMAP](../ROADMAP.md#next) and announced in the
[CHANGELOG](../CHANGELOG.md) when they land. Everything else is available on `main` today.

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
- **The snapshot store** lets a restarted worker warm-load the graph instead of rebuilding it. Today it is
  a file on local disk (`GRAPH_SNAPSHOT_PATH`, a PVC in Helm). Object storage (S3, GCS) is **planned**.
- **`GRAPH_LANES`** picks which lanes a worker process consumes: `all`, `control`, `engine`, `sync`,
  `enrich`, `respond`, or queue names ([Lanes](#lanes)). Unset means `all`, today's behaviour.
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
| `sync` | `sync` | no |
| `enrich` | `enrich` | no |
| `respond` | `respond` | no |

- **A lane is consumed only where a worker for it is wired.** A kind whose queue is outside the lanes is
  registered rescue-only, so the process never fetches it; each queue keeps its `queueWorkerCounts`
  concurrency.
- **Only a process holding every `control` lane can lead River.** It runs the periodic schedule, the
  rescuer and the cleaner, and at boot enqueues the boot correlate sweep and the enrichment full-pass
  check. Every other process sets River's `LeaderElectionDisabled`, carries no periodic jobs, and skips
  those boot steps.
- **A process that cannot lead waits for one that can.** At startup it waits up to 10 minutes for a
  River leader, then stops with an error naming `GRAPH_LANES`. A single worker set to `sync`, say, is
  refused instead of running with no periodic jobs.
- **Bad values stop the worker at startup:** an unknown name, a list that names no lane, or a lane this
  process has no worker for (for example `drift` with drift analysis off).
- **The startup log** says what the process took: `worker: lanes` with `graph_lanes`, `lanes` and
  `leader_candidate`.

What can be split today: one worker on `control,engine` with the graph engine (`GRAPH_RPC_PORT`), and
any number of `sync`, `enrich` or `respond` workers with `GRAPH_RPC_PORT` unset. Give those workers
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
| holds no node for a resource | reads it as missing: blast radius from ClickHouse, internet reach unknown |

"An unavailable engine" means what it means in process: exposure, privilege-escalation counts, blast
radius, deployment exposure and respond's blast walk read ClickHouse, and internet reach, which has no
ClickHouse fallback, stays unknown. No failure reads as 0 or as clean. A page whose first call fails
answers every read that way without calling again, so a down engine costs a page one call.
`graph_enrich_remote_graph_fallbacks_total{reason}` counts the calls that did not answer (`unavailable`,
`busy`, `not_ready`, `generation_moved`).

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
| Compose, VM | a second `graph worker` process with `GRAPH_LANES=engine` and `GRAPH_RPC_PORT`, and the worker on `control,sync,enrich,respond` without `GRAPH_RPC_PORT` |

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

Measured on production before the fleet and recheck reads changed (30 minutes, about 3,120 enriched
findings a minute): the fleet listings' hydrate was 58% of all ClickHouse bytes read, about 8 a page
at 54 MB each, plus the same number of 4 MB key reads; the recheck read 37 to 73 MB a call. The page's
one fleet read is about 80 MB for 8 or 65 CVEs and about 29 MB for one; the recheck reads about 4 MB
for 30 findings.

The drift check (the enrich sweep's check that admits findings whose inputs changed) reads its
graph inputs the same way: once per slice of 128 findings, one remote graph call and one privesc
count for the resources the graph cannot answer. It used to count a resource's privesc findings once
per finding, which on production was the largest single read of all (see the table below).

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

**Planned** (ADR 115). Only the first step is built: the drift check's per-page graph reads (above).

**Why.** A page hydrate decodes whole 8,192-row granules of wide `findings` rows, and a page's
ids, being hashes, land in most granules of their source. So a page's bytes grow with the size of
its source, not with the size of the page. Production, 13:23 to 13:37 UTC on 2026-12-26 (after
#417), 13,284 findings scored, every read classified by its query shape:

| read | calls | GB | CPU s | MB per scored finding | CPU ms per scored finding |
|---|---|---|---|---|---|
| drift check privesc count, one resource per call (fixed here) | 20,226 | 93.0 | 548 | 7.00 | 41.2 |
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

One production `vm_vuln` page of 52 findings, read three ways:

| read | MB | CPU ms |
|---|---|---|
| today's hydrate (every column) | 80.6 | — |
| `id`, `max(synced_at)`, `first_detected_at` of the same ids | 2.5 | 19 |
| their `finding_enrichment` outputs | 4.1 | 13 |

The two narrow reads are 6.6 MB together, about a twelfth. The rest of a hydrate is the wide
columns (`tags`, `description`, `title`, `remediation`), which change only when the finding does.

**What it holds.** A projection, beside the graph, of every current `findings` row: the version
(`synced_at`) and the columns scoring reads that a narrow read cannot cheaply return. It never
holds `finding_enrichment` outputs, `first_detected_at` (a minimum over every version), or
anything ClickHouse cannot reproduce.

**Consistency: ClickHouse names the version, the projection only supplies its content.** A page
reads, with read-own-writes as today, the version of each of its findings and their enrichment
outputs (the two narrow reads above, as one query per source). It asks the projection for exactly
those `(id, synced_at)` pairs. A row is served only when the projection holds that version; any
other answer (older, newer, not held, over budget, engine down, a refusal) is a miss, and the
page hydrates its misses from ClickHouse as it does today. A finding absent from the version read
is deleted, as an absent row is today. A version's content never changes: a sync writes a new row,
with a new `synced_at`, for any change. So a stale projection costs bytes, never a wrong score,
and no write path has to remember to update it.

The options weighed:

| option | why not alone |
|---|---|
| (a) the sync write path updates the projection | syncs run in other processes, and the engines are replicas: every write would have to reach every replica, and every other writer of `findings` (resolution, purge) would need the same hook. A missed write is silent staleness |
| (b) refresh by a `synced_at` watermark | keeps the projection current, but a page cannot know it is current without asking ClickHouse |
| (c) scoring still reads the changed finding | correct, but the changed finding's wide read is the cost |

The design is (c) for correctness, reduced to the narrow version read, with (b) for the hit rate.

**Rebuild and refresh.**

- **Rebuild** with each graph sync (`engineRefreshLoop`): one full read of the projected columns,
  swapped in whole. Measured: 185 MB, 1.5 CPU seconds and 546 MB of ClickHouse memory for 118,398
  findings. A page's misses during the first build read ClickHouse.
- **Refresh** on demand: a request naming a version newer than the projection's watermark starts
  one delta read, `WHERE synced_at > watermark - 2 minutes`, which the requests arriving meanwhile
  share (one in flight, at most one a second). The overlap re-reads an insert that landed late with
  an older `synced_at`. Measured: a 120-second delta read 329 rows and 0.34 MB, though `findings`
  has no skip index on `synced_at`. If it stops pruning as the table grows (`EXPLAIN indexes = 1`),
  a `minmax` skip index on `synced_at` is the fix.
- A row the refresh has not reached yet is a miss for that page only.

**RPC.** `POST /internal/graph/finding-state`, the request `{"findings": [{"id", "version"}]}`,
at most 128 pairs, on the enrich-context lane, with the same bounds, retries and fallbacks as
`enrich-context` ([Remote graph](#remote-graph)). The reply holds the matching rows and names the
engine and the projection generation. Every row is checked by its version, so a page needs no pin
across calls: a rebuild between two calls cannot change a version's content. In one process (the
Compose and Helm default) the same store is read in process. No new configuration.

**Memory.** Measured averages per finding: `id` 32 bytes, `resource_id` 42, `check_id` 19, `tags`
261 (6.3 keys), `title` 58, `description` 502, `remediation` 157. Each row is one packed byte slice
plus its version and a map slot (about 140 bytes of overhead); the low-cardinality columns are small
integers into shared tables.

| held | bytes per finding | per 100,000 findings | today (118,398) | 10x (2 million) |
|---|---|---|---|---|
| scoring columns without the free text | ~540 | ~54 MB | ~64 MB | ~1.1 GB |
| plus `title` and `description` of supply-chain package findings only (planned) | ~910 | ~91 MB | ~108 MB | ~1.8 GB |
| plus `title` and `description` of every finding | ~1,100 | ~110 MB | ~130 MB | ~2.2 GB |

Scoring reads `title` and `description` only for a supply-chain package's advisory platform, so
only those findings keep them; the alert path reads its own. An engine task is 8 GB, with
`GRAPH_MEMORY_MB=4096` for the graph and the build peak beside it, and the single-process worker 4
GB. So the projection gets a byte budget, by default an eighth of the process's memory limit
(`GOMEMLIMIT`, else the container's): 1 GiB on an engine task, 512 MiB on a worker. A finding past
the budget is a miss. Today's estate fits several times over; at 10x an engine task holds a little
over half, and the rest reads ClickHouse until the engine is sized up.

**Expected bytes per scored finding.**

| | enrich path, MB per scored finding |
|---|---|
| measured, after #417 | 16.1 |
| after the drift check's page reads (this change; the drift slices read about 160 times instead of 20,226) | ~9.2 |
| after the projection serves page hydrates | ~5.6 |
| after it also answers privesc, peer and fleet reads | ~3.6, most of it `ByIDs` callers outside the page |

At 10x a page's ids touch more granules of each part (about 28 of 37 for a `vm_vuln` part, against
all 4 today), so today's hydrate grows to roughly 560 MB a page, the narrow reads to roughly 30 MB.

**Failure modes.**

| when | the page |
|---|---|
| the projection is building, over budget, or behind | reads its misses from ClickHouse |
| the engine is down, busy or not ready | reads every finding from ClickHouse, after one call |
| the version read fails | fails, as the hydrate does today, and retries |
| a delta read fails | keeps serving exact versions; the watermark stays; the next request retries |

`graph_enrich_finding_state_total{result}` would count served rows and misses by reason.

**What stays on ClickHouse.** The version and enrichment read, the resolution recheck before
alerting, the KEV re-read, every miss, the projection's own rebuild and refresh, and every reader
outside enrichment.

**Remaining steps.**

1. The store in a sibling of `graphstore` the engine owns (`internal/app/findingstate`): build,
   delta refresh, budget, metrics, and the narrow `findings` reads in `internal/app/finding`.
2. The page reads through it in process, with tests: the latest version wins, a sync update is
   served to the next page (or read from ClickHouse until refreshed), a version mismatch and a miss
   read ClickHouse, a failed version read fails the page; and guard mutations for each.
3. The RPC and the remote client, with the replica, busy and not-ready cases.
4. Privesc counts, peer signals and fleet listings answered from the projection.

## Tiers

| tier | shape | status |
|---|---|---|
| **Small** | One worker running all lanes. Compose, one VM, or the Helm and ECS defaults. | available |
| **Medium** | Replicated `engine` processes plus object-storage snapshots, so a worker or engine restart causes no graph outage. | available ([Replicated engine](#replicated-engine)) |
| **Large** | Autoscaled `sync`, `enrich` and `respond` pools, with sync work split per account. | planned |

Until medium and large land, grow a small deployment by giving the one worker more CPU and memory and by
sizing ClickHouse ([Sizing](../deploy/README.md#sizing), [Sizing and benchmark evidence](performance/sizing.md),
[Worker capacity and backpressure](worker-capacity.md)). A worker restart then means a short graph outage,
covered by the ClickHouse fallback for traversals, while the new worker loads its snapshot or rebuilds.

## Per platform

### Docker Compose

Available: the small tier on one host, all lanes in the `worker` service, the snapshot on a named volume.
For evaluation; see [`deploy/docker-compose`](../deploy/docker-compose/README.md).

### EC2 or another VM

Available: the small tier, running the image with Compose (as above, with external datastores) or as
systemd units, one per process (`graph serve`, `graph worker`, a `graph migrate` run before each upgrade).
Keep exactly one worker holding the control lanes and the graph.

Available: extra `graph worker` processes on `sync`, `enrich` or `respond` beside one worker on
`control,engine` ([Lanes](#lanes)), reading its graph over the internal RPC when they set
`GRAPH_RPC_URL` ([Remote graph](#remote-graph)).

Planned: a separate Auto Scaling group per role (`engine`, then `sync`, `enrich` and `respond` pools),
each instance setting `GRAPH_LANES`, with snapshots in S3.

### AWS ECS Fargate

Available: the small tier from [`deploy/terraform/aws-ecs`](../deploy/terraform/aws-ecs/README.md): serve
behind an ALB, one worker service reached through Service Connect, a one-off migrate task, and an
optional private S3 snapshot bucket that the release does not write to yet.

Available: the queue-age signal to scale on, published by the worker to CloudWatch when
`QUEUE_METRICS_CLOUDWATCH_NAMESPACE` is set ([Queue metrics for autoscaling](../deploy/README.md#queue-metrics-for-autoscaling)).

Available: an `engine` service of graph replicas (`engine_service_enabled`), with S3 snapshots
([Replicated engine](#replicated-engine)).

Planned: an ECS service per remaining role, all on Service Connect; worker pools autoscaled on
that queue age; Fargate Spot for the pools that can be interrupted (`sync`, `enrich`), never for `graph`.

### EKS or another Kubernetes cluster (Helm)

Available: the small tier from [the Helm chart](../deploy/README.md): a serve Deployment that scales, one
worker Deployment (the chart refuses more while the graph engine is on), the snapshot on a PVC, and the
optional scanner Deployment.

Available: `engine.enabled` adds a `graph-engine` Deployment of graph replicas behind the graph Services
([Replicated engine](#replicated-engine)).

Planned: a Deployment per remaining role; snapshots in GCS; pools scaled
by an HPA or KEDA on queue depth or age.

See [Choosing a deployment](deployment-options.md) for prerequisites, upgrades and image verification on
each platform.
