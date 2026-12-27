# ADR 116 — Per-field logic versions: a fix re-scores only what it can change

**Status:** accepted (2026-12-27, built in #447) · replaces the single global `enrichcache.LogicVersion` as the
unit of re-scoring · builds on the budgeted pass of #424

## Context

### How re-scoring worked before this ADR

All references are to `main` at #442.

- **One global version.** `enrichcache.LogicVersion` (`internal/app/enrichcache/domain.go:208`,
  `"v38"`) named the whole enrichment logic: every scoring source, the must-fix classifier, the
  safety class, routing, the consistency gate and the belief. Any fix that could change any
  finding's output bumped it.
- **The change gate.** `Fingerprint` (`fingerprint.go:85`) hashed `LogicVersion` plus the finding's
  inputs (`FingerprintInput`, `fingerprint.go:26`: source, check, type, severity, resource, KEV,
  exposure, privesc and reach buckets, root-cause counts, secret validity, escalation, peers, SBOM
  coverage, correlation staleness). `ContextFingerprint` (`:107`) hashed the inputs alone. The
  enrich worker skipped a finding whose `input_fp` matched and whose last enrichment was inside
  `ENRICH_MAX_AGE` (`jobs/enrich_result.go:59`, default 24h, `jobs/enrich.go:37`). A bump changed
  the prefix, so every finding missed the gate at once.
- **Logic-only misses.** `logicOnlyStale` (`enrich_result.go:71`) told a miss caused only by the
  version (context fingerprint unchanged) from a real input change; the drift sweep skipped those
  (`enrich_sweep_check.go:130`) and left them to the pass. `versionOnlyNoOp` (`:117`) skipped
  decide and alerts when the re-score kept the band.
- **Stored verdict version.** `enrich_cache.logic_version` (Postgres migration 00053) recorded the
  version each cached verdict was computed under; `ScoreLogic` (`domain.go:240`) served
  `score_logic_stale` on the finding context.
- **The pass (#424).** `TriggerFullPassIfVersionChanged` (`jobs/reenrich.go:580`) started
  `ReenrichWorker` when `enrich_logic_version.version` differed from `LogicVersion`. A pass walked
  the KEV findings, then `LogicVersionHotScope` (`domain.go:216`, ordering only and empty since
  v36), the stale page and high bands, then **every open finding behind the cutoff in ClickHouse**
  (`reenrich.go:338`, `OpenIDsBehindCutoff`), then restarted over the stale ids at most three times.
  Rounds ran at `REENRICH_FINDINGS_PER_MINUTE` (230) while change-driven work waited and
  `_MAX` (1000) while it was idle (`reenrich_budget.go:103`).
- **No per-source versions and no scope guard.** #423 and #426 made the drift check and the
  exposure read per page; #424 added the hot scope, which orders the pass but re-scores every
  finding all the same. Nothing tied a source to a scope, and the only behaviour guards were the
  decision-table pins (`TestClassifyMustFixDecisionTableIsPinned`, `enrich/mustfix_test.go:927`),
  which fail on a change but are not tied to any version.
- **Stored outputs per finding.** `finding_enrichment` (`finding/repo_enrichment.go:15`): `score`,
  `score_band`, `known_exploited`, `dependents`, `dependents_read`, `unused`, `safety_class`,
  `fix_target`, `must_fix_class`, `must_fix_reason`, `owner_team`, `owner_source`,
  `owner_confidence`, `environment`, versioned by `enriched_at`. Beside it the per-source factors
  (`signals`) and the belief (`beliefs`). `enrich.Service.prepare` (`enrich/service.go:236`)
  computes them in one pass: the sources and `Aggregate`, then concurrently `routingOf` (which
  reads the score), `assessSafety` and `assessMustFix`, then `reconcileConsistency` over all three.

### What a re-score costs

Measured on production (read-only), comparing the v38 wave hour (2026-12-27 10:00 UTC, 24,262
findings re-scored) with a quiet hour (03:00 UTC, about 30 enrichments), user `graph`:

| | quiet hour | wave hour | per re-scored finding |
|---|---|---|---|
| ClickHouse queries | 31,912 | 138,082 | about 4.4 |
| bytes read | 164 GiB | 872 GiB | about 31 MB |
| CPU | 816 s | 3,732 s | about 0.12 s |

The 26 Dec wave (v37, 15:00 to 17:00) rewrote 98,000 rows in two hours (63,642 and 34,042 an
hour) at the pass ceiling, with 6,584 and 4,198 CPU seconds those hours. A re-score never calls an
LLM itself: it enqueues a decide only when the band moved and the score is at least pipeline,
and respond reuses its reasoning cache unless the band or evidence moved. 3,160 of 111,768 open
findings are at pipeline or above; the decision trail shows about 530 decisions an hour in the
26 Dec wave against 150 to 350 otherwise, so on the order of one decide per 200 to 300 re-scores.
The cost of a wave is ClickHouse and the pool that runs it (the `reenrich_bulk` pool since #445), not the LLM.

A bump also stamped every row it re-scored with the same `enriched_at`, so the 24h freshness
backstop brought the whole wave back a day later, every day. Each finding's backstop is now
`ENRICH_MAX_AGE` moved by up to a quarter either way by a hash of its id (18h to 30h at the
default): a cohort's first return spreads over 12 hours, and since each finding keeps its own
period the cohort keeps spreading.

## Decision

### 1. Every stored output has its own version

`internal/app/enrichcache/fields.go` declares the fields, once:

| field | columns | reads | filled by |
|---|---|---|---|
| `dependents` | `dependents`, `dependents_read` | | backfill |
| `safety` | `safety_class`, `unused`, `fix_target` | `dependents` | re-score |
| `must_fix` | `must_fix_class`, `must_fix_reason` | | re-score |
| `score` | `score`, `score_band` (and `signals`) | | re-score |
| `routing` | `owner_*`, `environment` | `score` | re-score |
| `consistency` | none (rewrites score, class, safety class) | `score`, `must_fix`, `safety` | re-score |
| `belief` | `beliefs` | `score`, `must_fix`, `consistency` | re-score |

`id`, `enriched_at` and `known_exploited` (written by the KEV refresh) are versioned by no field.
Each field has a version history: `Bumps[0]` is version 1, the logic of global v38, over every
finding. A fix appends a `Bump{Version, Scope, Why}` to the field whose computation changed. The
scope names the sources, check ids or finding types the change can move (any list matching puts a
finding in it; a superset only costs re-scores). A finding's version of a field is the newest
bump whose scope holds its key, so a bump outside the scope leaves its stored version current.

A finding is stale for a field when its stored version is not the one its key is computed under
now, or its row is on another global version. Its inputs changing is the change gate's business,
as before. The **cascade** is declared, not inferred: a stale re-scored field re-scores itself and
every field that reads it (`Dependents`, `PlanFor`). A must-fix bump re-scores must-fix,
consistency and belief; a score bump adds routing.

The global `LogicVersion` is frozen at `v38`. The encoded logic of a finding is `v38`, then
`+field.N` for every field past version 1, so a row on the baseline encodes exactly as before.

### 2. Storage and the change gate

- `enrich_cache` (Postgres migration 00070) gains `field_versions jsonb` (a full enrichment stores
  every field at its key's version) and the key: `source`, `check_id`, `finding_type`. A row
  written before reads `'{}'` (version 1 of every baseline field) and an empty key, which matches
  every scope, so a scoped bump never skips a row whose key it cannot read.
- Such a row is counted stale by every scoped bump, while the change gate, which hashes the real
  key, finds it current and skips it: the pass would walk it on every restart and end
  unconverged. So whenever the gate finds a keyless row current (an enrich visit, or the drift
  check that visits every finding within its backstop) it records the row's key and the
  re-scored fields' versions for that key (`RecordKey`, only while the fingerprint still matches
  and no key is stored). Each legacy row costs one write, once; until then `score_logic_stale`
  reads true for it under a scoped bump, which errs toward re-scoring.
- The fingerprint prefix is `VerdictVersion(key)`: the global version and the re-scored fields
  past version 1 for the finding's key. A scoped bump moves the fingerprints of the findings in its
  scope only; `logicOnlyStale` and `versionOnlyNoOp` work as before, on those findings. A
  backfilled field never moves the prefix.
- `StaleLogic`, `StaleLogicIDs`, `CountBackfill` and `BackfillIDs` select in SQL with the registry's
  bumps as a `jsonb_to_recordset` parameter, the same rule `StaleFields` applies
  (`TestPGRepo_FieldVersionsSelectOnlyRowsInScope` runs both against Postgres).
- `ScoreLogic` is stale when a re-scored field is; a backfill still due does not make the score,
  band or class stale. The API shape is unchanged.

### 3. The pass re-scores only what a bump reached

`Signature()` (every field's current version) replaces `LogicVersion` as the pass watermark and
the round's `Version`. The pass keeps its order and its #424 budget: KEV, the hot scope (now
derived from the newest scoped bump of each re-scored field), the page and high bands. Its corpus
walk now lists the findings `enrich_cache` records a re-score is due for, instead of every open
finding behind the cutoff: a bump that reaches 11 findings enqueues 11, not 111,768 cheap skips.
The KEV and hot-scope walks still read ClickHouse; a KEV finding outside the bump's scope costs a
change-gate skip.

### 4. A new stored field is filled by a backfill

A field may declare a `Backfill`: `Writes`, the columns it rewrites in place, each with the value
that reads unknown; and `Checks`, the columns it recomputes only to compare, because another field
reads them. Once no finding needs a re-score, the pass walks each backfilled field's due rows
(`ReenrichAllArgs.Backfill`), under the same rate budget, with a two-minute page budget per round.
For each page of 128 it reads the findings fresh, and `enrich.Service.Backfill` recomputes only
the field:

- a row whose checked column moved is **drift**: the reading field was graded on the old value,
  so the row's fingerprint is cleared and it is admitted for a re-score, and it stays due until
  the re-score stores it. The clear is what makes the visit a re-score: the fingerprint hashes no
  dependents count and a backfilled field is not in its prefix, so admitted as it is the row
  would be skipped as fresh. A clear that fails admits nothing;
- a row whose written column moved is written as the stored row carried forward with only that
  column changed and `enriched_at` 1 ms past the row it copies, so a concurrent enrichment, always
  stamped later, wins (the KEV refresh's carry-forward, `jobs/kev.go:166`, stamps now);
- a row already right is recorded filled without a write;
- a read that fails leaves its rows unmeasured: not written, not recorded, still due.

`MarkBackfilled` records the version per row in Postgres. Until a row is filled it reads the
column's DEFAULT, which must be its unknown value (`TestBackfillColumnsDefaultToUnknown`): never
clean. The pass is recorded complete only when nothing is due; with rows still due after the walk
it walks them again, at most three times, and the 6-hour trigger counts them as unconverged.

`dependents` is the first user. Its backfill reads the seeds and the dependent edges of a page in
two queries (`asset.MeasureDependents` through `dependentsOf`, the rule `assessSafety` stores),
writes `dependents_read`, and checks `dependents`, which the safety class reads. Under this design
#442's column would have been a backfill of 111,768 rows at about two small reads per 128 rows,
and its must-fix change a must-fix bump scoped to the threat sources.

To add a stored field: add the column with its unknown DEFAULT, declare the field with `Baseline`
false (rows written before hold none of it) and a `Backfill`, implement its case in
`enrich.Service.Backfill`, and compute it in `prepare` so new enrichments store it.

### 5. The scope guard

`TestFieldOutputsStayInScope` (`internal/app/enrich`) runs each probed field's own code over a
fixture of every source and type production holds, plus the threat sources the code branches on
(GuardDuty, its DNS observations and coverage, Security Command Center, Defender) and nuclei, on
a fixed estate with deterministic fakes for the graph and ClickHouse reads:

- must-fix through `assessMustFix` with reach, blast, supply-chain lineage, SSO and RBAC fakes,
  and `observedExposureReason`;
- safety and dependents through `assessSafety` and `dependentsOf`;
- the score through 18 of the 21 production sources (every one but the three below) and
  `Aggregate`;
- the consistency gate over those.

The results are compared with `testdata/field_outputs.json`, recorded with the versions of the
field and every field it reads:

- an output that moved with no version change fails;
- `-update-field-outputs` records new outputs only after a bump, and only if every moved fixture is
  in the scopes of the bumps since; it keeps the outputs before them, so every run re-checks the
  claim, and narrowing a scope after recording fails.

Not probed, each listed with why, and required to be: routing and belief (their logic has its
own table tests), and the scoring sources `DNSTakeover` (resolves DNS), `TakeoverProbe` (an HTTP
probe) and `SupplyChainExposure` (the graph engine's package lineage).
`TestProbedScoreSourcesCoverTheWiredOnes` reads the worker's source wiring and fails a source
that is neither probed nor listed. A change to an unprobed source without a bump is not caught
by CI; on stored findings it lands only when the freshness backstop re-scores them (within
the finding's backstop, `ENRICH_MAX_AGE` ±25%, 18 to 30 hours by default, of its last enrichment), not never. `TestEveryEnrichmentColumnHasOneField` holds every
`finding_enrichment` column to exactly one field. The decision-table pins stay.

### How per-source scope composes

There is no per-source version: a source's change is a bump of the field it feeds (a scoring source
feeds `score`, a must-fix branch feeds `must_fix`), scoped to the sources whose findings it moves.
Two fixes on different branches bump different fields, or the same field to consecutive versions,
and neither re-scores more than its scope; v31's "holds both" re-enrichment has no equivalent.

## What still needs a full re-score

- A change that moves a re-scored field for every source: v14's blast-walk edge set, v22's owner
  normalisation, v37's unreachable penalty. Declare it `Scope{All: true}`; the cost is today's.
- A change to `FingerprintInput` that every finding hashes: the context fingerprint moves, so the
  drift sweep re-scores as for an input change. Keep new inputs unhashed when empty, as the existing
  ones are.
- A row on another global version (none after the pass that preceded this ADR).

## Compatibility and migration

- Version 1 of every field is v38: existing rows keep their `input_fp`, their `logic_version` and
  the pass watermark (`Signature()` is `"v38"`), so deploying this changes no fingerprint and starts
  no pass.
- Rows written before 00070 read version 1 of every field and an empty key, so the first scoped
  bump after deploy also re-scores the rows that have not been enriched since (all are, within the
  18 to 30 hour backstop).
- The #424 budget, priorities, backpressure and triggers are unchanged; the backfill runs inside
  the same pass. The wave's batches run on the `reenrich_bulk` lane (#445); the coordinator stays on
  `reenrich`.
- Rolling back to a build without this ADR: its `LogicVersion` is still `v38` and it ignores the
  new columns, so it scores as before. Its cache writes leave `field_versions` and the key as they
  were while rewriting the verdict with its own logic. That is harmless at the baseline (the old
  build's logic is version 1 of every field). It is not after a bump: if a bump is deployed, rolled
  back and deployed again, the rows the old build re-scored still claim the bumped version and the
  pass skips them. Bump the field again on the roll-forward (or clear those rows' fingerprints) to
  reach them; until then the freshness backstop re-scores them.

## Estimated effect, on production's open findings (2026-12-27)

| change | before | now |
|---|---|---|
| v38: threat coverage must-fix + `dependents_read` | 111,768 re-scored | 11 re-scored (`aws_guardduty`) + 111,768 backfilled, about 870 pages |
| v35: takeover probe | 111,768 | the takeover check's findings (0 open) |
| v30: secrets, IaC, code scanning | 111,768 | 3,415 |
| v33/v36: package advisories | 111,768 | 80,631 (`supply_chain`, `vm_vuln`, `base_image`) |
| v26: privesc and root | 111,768 | 2,778 privesc plus the root checks |
| v14, v37: every source | 111,768 | 111,768 |

At 4.4 queries, 31 MB and 0.12 CPU s per re-score, a v38-shaped fix drops from about 3.4 TB read
and 3.7 CPU hours to about 0.3 GB for the 11 re-scores plus the backfill. The backfill reads each
page's findings with the enrich hydrate (`ByIDs`, about 51 MB per 128-finding page on production
today, ADR 115), so about 45 GB over 870 pages, four queries a page: some 75 times less than the
re-scores it replaces, and a narrower read would cut it further.

## Not in this ADR, next

Re-scored fields are still recomputed together: a must-fix bump re-scores the whole finding (all
of `prepare`) for the findings in its scope. Running only the stale fields and their cascade (a
consistency bump without re-reading the sources, which needs the stored factors) is the follow-up;
the plan (`PlanFor`) already names the fields.
