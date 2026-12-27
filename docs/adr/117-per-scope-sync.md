# ADR 117 — Per-scope sync jobs and shared API rate budgets

**Status:** proposed (2026-12-27) · alongside ADR 002 (job lanes) and ADR 087 (no autonomous
remediation; nothing here writes to a cloud)

## Context

One connector sync is one River job: it collects every scope of the connector (an AWS account's
regions and its global services, every repository of a GitHub installation) inside one 30-minute
job, of which collection gets 20 minutes, and then writes the result. Measured on a production
instance (CloudWatch `connector sync phases` and `github: sweep phases`, 2026-12-26 and 27):

- **GitHub.** The largest installation has 1,044 repositories. Each periodic sync runs 21 to 25
  minutes and ends "collection exceeded its time budget (20m0s); 805 scopes not read", in every one
  of the runs looked at. It is latency-bound, not rate-bound: a sync makes about 1,700 REST and 700
  GraphQL calls and ends with 13,700 of 15,000 core calls left. The source scan alone took 869 to
  1,188 seconds.
- **AWS.** The largest account (34 scopes: 33 regions and global services) collects in 363 to 457
  seconds, and that is the sum of its per-region times: the region loop is sequential. Regions take
  from 1.4 seconds (ca-central-1) to 61 seconds (eu-west-1, us-east-2); global services take 49 to
  54 seconds; an unreachable me-south-1 costs 21 seconds of probes on every sync. Analysis
  (CIEM) adds 50 to 86 seconds and the write 4 to 11.
- With two sync tasks, one connector is still one job on one task.

## Decision

1. **A sync splits into per-scope jobs.** A collector that implements `collect.ScopedCollector`
   plans its sweep as units (`PlanScopes`): AWS one per region and one for global services. The
   coordinating `sync_connector` job records the run (`sync_scope_runs`, keyed by the sync run id,
   at most one per connector) and its units (`sync_scope_units`), inserts the first units'
   `sync_scope` jobs in the same transaction, and snoozes. Each unit job leases its unit, reads its
   scopes (`CollectScopes`), and spools the `collect.Part` (gzipped JSON) as it records the outcome;
   in that transaction it queues the next pending unit and, when it was the last, wakes the
   coordinator (`JobRetryTx`). The coordinator also looks every 30 seconds.
2. **One write phase, unchanged.** When every unit has reported, or the run's 45-minute budget has
   ended, the coordinator joins the parts (`Join`) and hands the result to the same write phase a
   single-job sync runs: fingerprint, diff, CIEM, deletion reconcile with #421's two-absence
   confirmation, `MarkEdgeSetComplete` supersession, `inventoryReadCond` stamps, the load-set
   marker, the correlate coalescer, the connector's note and phases line. The sweep's start, for
   every stamp and cutoff, is the run's start. `Collect` is `Join` of one part over every scope, so
   the single-job path and the split one run the same code
   (`TestSplitSweepEqualsTheSingleJobSweep`).
3. **A unit that did not report is read nowhere.** A failed or lost unit has no part, so none of
   its claims exist; its scopes are unread, the sweep is partial, and a failure is never a budget.
   `holdUnread` enforces that after `Join` whatever the collector did: it adds the unread scopes,
   takes them out of `ReadScopes` and drops any claim on them (`Result.DropCompleteIn`, the one
   remover beside `MarkCompleteFor`; AWS global services, which claim under `global/`, are mapped
   to it in AWS `join`). Units cut by the run's budget get the budget note a cut collection gets,
   so the existing backlog and stuck-scope accounting applies to them. So does a scope its own
   unit's deadline cut: a single-job sweep stamps its leading scope read even when cut, so it cannot
   starve the scopes behind it, but a unit's scope always leads its unit and has a job of its own,
   so the coordinator leaves it unstamped (`unstampCut`) and it leads the next run. A unit that
   failed, or whose attempt failed and was waiting on its retry when the budget ended, is a failure
   with its recorded error, never a cut. A run in which no unit got to run before its budget ended
   read nothing and failed nothing: it is a capacity deferral, not a sync outcome. The run is
   closed so the retry plans afresh, and the connector's note says so with how many runs in a row
   (`connectors.scope_run_deferrals`), keeping what the last finished sync noted; its status,
   streaks and sync times are untouched, and the next finished sync replaces the note. A scope its
   unit's own deadline cut is named with a scope job's budget, the rest with the run's.
4. **Leases and rescue.** A unit's lease is its job's 15-minute timeout. A unit job killed mid-read
   is rescued after 21 minutes (`shortRescueKinds`), when its lease has run out and the retry takes
   the unit over; the dead attempt's late result is not recorded. A unit whose job River discarded
   without a report is failed by the coordinator and replaced by the next pending unit. A run whose
   coordinator is gone is closed by the connector's next sync. A failed read retries twice, then is
   recorded failed; a permanent one (`collect.ErrPermanent`) is recorded at once.
5. **Bounded fan-out on the sync lane.** Unit jobs ride `queueSync` (its `queueWorkerCounts` entry,
   `syncWorkers`, is unchanged) under the `Sync` capacity class, at most six in flight per run, so
   one connector cannot fill the lane. The `sync` preset also consumes the `advisories` lane (#445):
   its jobs have their own River worker, and as a heavy `Bulk` phase they are admitted ahead of
   light work that queued after them, which waits for headroom, so a run's unit jobs cannot starve an
   advisory refresh. While one runs, a unit job without headroom is deferred; a unit still deferred
   when the run's budget ends is cut like any unread scope and leads the next run.
   A coordinator that waits holds no worker slot; each of its 30-second looks passes through the
   capacity middleware under its connector's held-bytes claim, holding it only for the look. A
   security-group refresh waits while its connector has a run whose coordinator River still holds,
   so a run's older reads never publish after the refresh; a run whose coordinator is gone is
   closed by the refresh instead of holding it off.
6. **Shared rate budgets, only where jobs share an API.** `collect.RateBudget` is a token bucket per
   key in Postgres (`api_rate_budgets`), shared by every worker, keyed
   `aws/<account>/<service>/<region>` (AWS throttles per account, Region and API). Only a split
   sync's unit jobs draw on it; a single-job sync draws on none, so no sync is slower than before.
   Units are one per region, so they share a key only for a global API: IAM, which every region's
   unit calls for the account's instance profiles beside the global unit's IAM reads, is the one
   key with a budget. Every other key passes straight through, without a Postgres round trip. A
   budgeted call attempt, retries included, draws on it (an SDK middleware inside the retry loop),
   and a throttle answer pauses the key for every caller. A wait past the collection deadline fails
   the call as a throttle, which the sweep notes name as a partial cause. A process leases a
   quarter-second of tokens per round trip, runs at most four bucket transactions at once, and asks
   once per key at a time; a store that cannot be read leaves each worker on its own bucket at the
   same limit. A provider's key gets a budget once two jobs share it: GitHub's installation token,
   `github/<installation>/<core|graphql>`, drawn on by every request of a repository batch, paused
   for every batch by a secondary limit and by a primary window nearly spent until it resets.
7. **Per-scope state** is the existing `connector_scope_reads`: units are planned least recently
   read first, and the scopes a CloudTrail probe named first of all.
8. **GitHub splits into an installation unit and repository batches.** The installation unit (its
   scope is the installation id) reads what is installation-wide: the App inventory's assets, the
   org posture, image commits, and the repositories that departed. Each batch reads 50 repositories
   in sweep order through every per-repository phase, with the App inventory read again only for
   its coverage stamp. The installation's own listings (repositories, workflows, App token scopes
   and installations, organizations, personal access tokens) retire whatever stored row they no
   longer return, so `join` claims them only when every unit reported, no part was cut and the
   repository listing was whole. A repository's own claims stay with its batch. A package two
   batches' SBOMs share is kept once.

## Compliance: a scope that is persistently unreachable

A connector's partial streak makes its whole cloud stale for compliance, so one region's gap
withholds every control. Two cases differ:

- **Unreachable for environmental reasons** (an egress rule blocks me-south-1). This is already a
  stated exception: a region unreachable for more than 24 hours is `ExcludedUnreachable`, a sync
  whose only gap it is is not partial (`gapOnly`), and every assessment names it. Nothing changes.
- **A gap confined to some scopes** (one service denied in one region, a timeout in another). This
  should not make the whole cloud stale, but neither may it read as clean. The proposal: record each
  scope's outcome with its read time, and have compliance withhold only the checks whose resource
  types were not read in full in those scopes, naming them as unassessed. It is not implemented
  here: compliance today knows connectors, not scopes, and doing it cleanly means carrying the
  per-scope, per-type read outcome to the rollup. It is a follow-up.

## Consequences

- AWS collection becomes the slowest unit rather than the sum of all of them. A 1,044-repository
  GitHub installation is 21 batches of about four minutes each, six at a time: one run of about
  15 to 20 minutes reads it in full, where one job read about 240 repositories before its budget.
- A connector's state now spans jobs, in Postgres. A spool row lives only while its run is open.
- The `SyncConnectorArgs` unique slot is held by a snoozed coordinator for the whole run, so a
  CloudTrail probe during a run is found again by the next tick after it.
- Postgres migration 00071.

## Known degraded-but-safe cases

- A unit whose job River discarded between the coordinator's last look and the run's deadline is
  reported as cut by the budget, not as failed. Its scopes are still unread and the sweep is still
  partial, so nothing is retired; only the cause reads as a budget (amber) instead of a failure
  (red), and the next run reads the scope first. Telling it apart on the budget's end needs the run
  to record which units it cut before it cancels them, so a resumed coordinator does not read its
  own cancellations as losses.
- A coordinator retried after a failed write replans under the same run id. Its units' jobs carry
  the plan time in their unique key (`SyncScopeArgs.PlannedAt`), so they are never skipped as
  duplicates of the earlier plan's jobs that are still winding down.

## Follow-ups

- GCP (per project) and Azure (per subscription) implement `ScopedCollector`.
- The per-scope compliance staleness above.
- A run limited to the scopes a CloudTrail probe named, once a partial sync can say it read only
  those.
- A transient per-scope partial (a timeout) re-read within the run's budget.
- Key unit jobs for memory admission (today they are limited by count alone), and stamp the bucket
  with Postgres's clock rather than each worker's, so a skewed worker only ever slows itself.
- Map a unit's scope to its claim prefix explicitly (AWS global services claim under `global/`);
  today only the global unit makes those claims, so no claim of an unread unit can survive.
