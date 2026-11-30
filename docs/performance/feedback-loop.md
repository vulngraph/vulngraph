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

## Deployment-to-answer baseline

Start with 5,000 assets and 100,000 active findings. Use actual ClickHouse,
Postgres, River, and Ladybug, an isolated image source, and a local HTTP OSV
server with fixed answers. Record the deployed source, enabled feeds, scan
cursor state, and actual timer eligibility. Run a sync wave and a full
correlate during deployment and retain their observed overlap. The existing
dense misconfiguration fixture omits image/advisory matching and cannot
measure this product path by itself.

Deploy three identities with independent expected answers: a vulnerable
exposed workload, the same vulnerable software in a private workload, and a
clean exposed workload. Join the evidence on the deployed workload and digest.
Check all three through the public read path on each observation. Keep both
negative controls active throughout the observation window. Then remove
exposure while retaining the vulnerable digest and both edge endpoints.
Measure deployment-to-first-correct-answer and remediation-to-first-clear
separately. Record detection at ingest, scan start/completion, advisory
match, edge persistence, graph publication, score update, and API read.
If an answer never appears in the declared window, report the elapsed lower
bound and last completed stage. An explicitly triggered scan or rebuild
belongs to a separate diagnostic run.

| Stage | Controlled evidence |
| --- | --- |
| Inventory | Initial, identical, changed, partial, confirmed deletion and reappearance listings. Check first detection, last observation, departure proof and final inventory. |
| Matching | Introduce a digest with a known vulnerable package. Count actual OSV HTTP requests. Repeat the digest across scopes inside the 20-hour scan window; distinguish scan deduplication from retained per-workload exposure. Publish a new advisory for a previously clean, already-scanned tuple and observe eligibility separately from finding creation. |
| Correlation and publication | Add and remove an exposure-granting input with both endpoints live. Check ClickHouse and the served native graph separately. Exercise the 48-hour edge visibility boundary with fixture timestamps on both sides and a controlled publication. Record wall-clock time separately when measuring a real deployment. |
| Enrichment | Change severity on an otherwise unchanged asset. Independently change the graph-derived exposure bit. For an uncovered input, grow blast radius across a scoring threshold while holding exposure, reach bucket, and finding fields fixed. Record cache outcome, selected factors and score at each ordinary pass and at the age backstop. |
| Queue liveness | Queue a graph build behind a light backlog. Introduce an urgent job while all execution slots are occupied by waiters. For a near-rescue-age attempt check remaining execution budget, snooze/attempt count, successful retry and any overlapping execution. Record per-kind admission and completion times; test each mechanism independently. |
| Recovery | Interrupt between a durable write and acknowledgement. Verify exact recovered outputs, attempts and externally visible side effects. |

Use the 100k-asset / 2M-active-finding tier for the complete lifecycle with
live reads after validating the smaller product path. Reserve 1M / 20M for a
declared capacity claim. For a pilot, replace synthetic sizing assumptions
with read-only aggregate counts: active assets and findings by scope, the
largest scope's open findings, peak hourly changed assets/findings, and
observed read concurrency. Give the measurement window and distinguish
semantic changes from repeated observations. Use aggregate exports only.

For a DNS-heavy pilot, count provider record sets and distinct stored asset
IDs separately. Report counts by type, zone-to-record edges, matched
record-to-target edges, busiest zone, changed record sets per hour, and
findings per type. Record values in one set are metadata on a single asset.
At this revision the GCP DNS collector keys by project, zone and name,
omitting record type. The Route 53 collector includes type but omits the
routing set identifier. Record sets sharing those keys cannot be counted as
distinct graph IDs. Include same-name A/AAAA and routed records in the
fixture and check expected identities before using its asset total for sizing.
Keep the dense 20-findings-per-asset stress case as a separate workload.

The earlier 5k / 100k lifecycle verified its wave outputs but recorded one
ClickHouse network exception (210) on the Findings List key-selection query,
ID `fd7e1e1f-0fa1-4c77-8084-34c6da7411db`, at 17:42:16.471687 UTC on
2026-11-29. The retained terminal export lacks the exception message.
Its timing is consistent with reader shutdown; the cause remains unconfirmed.
Keep that run outside the clean reference set.

On 2026-11-30 a fresh initial-only 5k/100k background completed in 15.75s
of test time. The post-drain audit matched all 100,000 expected static
factors. Four read paths completed 15 requests each with zero errors.
All 3,971 recorded ClickHouse terminals were QueryFinish. This run prepares
the background for the deployment test. It did not deploy an image.

The companion integration test `TestDeploymentFixtureImageAdvisoryMatching`
exercises the image manifest parser and production OSV adapter over loopback
HTTP. Publishing a fixture advisory then explicitly rescanning the same
requests 2.19.0 digest changed its package finding count from zero to one.
The requests 2.32.0 control stayed clean. The two worker tests
`TestImageVulnWorker_ScansECSAndCloudRunImages` and
`TestImageVulnWorker_RecentlyScannedDigestsAreSkipped` separately exercised
cross-provider digest deduplication and cursor eligibility with test stores.

For the end-to-end read, trace the specific workload through its digest to
the affected package and check the advisory ID and exposure of that workload.
The named query `supply_chain_exposure` seeds by risk score and internet hops
and traverses direct package dependencies. Its output alone cannot establish
that a specific pod runs a vulnerable digest. Appearance and clearance times
remain unmeasured.

In the ordinary-schedule deployment observation, 100 AWS connector syncs and
a full correlation were enqueued before the three workloads were introduced.
The first sample showing all three workload-to-image links was at 4.82s.
Across 30 samples ending at 60.74s there were zero image pulls, zero advisory
batch requests, and no positive combined answer. The image and advisory
refresh jobs were still scheduled. Clearance could not be timed. The AWS
SDK used an in-process HTTP transport for this run. An earlier loopback TCP
measurement exercises the transport separately. [Observation results](results/deployment-observation-2026-11-30.json)

Run the mixed known-answer fixture with the connector-envelope runner and
`PERF_ENVELOPE_TEST='^TestMixedSecurityEstate$'`. It uses host Go and Helm to
produce three connector outputs from AWS SDK fixtures, GitHub SPDX reports
served over local HTTPS, and two rendered Pods with simulated running status.
River sync workers ingest these observations after the 5k EC2 / 100k GuardDuty
background is verified. The test expedites the scheduled OSV singleton for
the package-matching case. It reads each positive and negative case through
the Findings API and checks both persisted repository dependency edges.
The four targeted checks cover package advisory matching, IMDSv2 enforcement,
public SSH ingress, and privileged containers. The 100k background measures
GuardDuty density; the four pairs measure cross-provider correctness.

The first completed run verified the four positive findings, all four controls
and the two repo-to-package links. Mixed sync through final verification took
2.16s with the explicit advisory dispatch. [Mixed results](results/mixed-security-2026-11-30.json)
