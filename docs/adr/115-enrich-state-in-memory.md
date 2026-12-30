# ADR 115 — Enrich state in memory: ClickHouse names the version, the projection supplies its content

**Status:** partially implemented (proposed 2026-12-26, revised the same day after review; the per-page reads and the `synced_at` index are built, the store is not) · alongside [ADR 101](101-native-graph-engine.md) (the graph
engine) and ADR 071 (worker memory budget)

## Context

An enrich page (up to 128 findings) hydrates its findings from ClickHouse with read-own-writes, so
it scores the row the sync just wrote. The hydrate reads every column, and `findings` keeps
8,192-row granules ordered by `(source, id)`. A page's ids are hashes, so they land in most
granules of their source, and the page decodes those granules whole: a production `vm_vuln` page
of 52 findings read 80.6 MB. A page's bytes therefore grow with its source, not with the page. At
10 times today's estate (about 1.2 million findings) a page would read roughly 600 MB.

Measured after #417 (production, 13:23 to 13:37 UTC on 2026-12-26, 13,284 findings scored), the
enrich path read 16.1 MB and 65 CPU ms of ClickHouse per scored finding. The largest part, 7.0 MB,
was the drift check counting a resource's privesc findings once per finding; that and the
per-finding exposure read are now read once per page or slice. The hydrates were most of the rest:
3.9 MB (`BySourceIDs`), 3.1 MB (`ByIDs`, mostly outside the page) and 0.2 MB (`Get`).

Every row of one `Upsert` carries one `synced_at`, and a sync re-records every finding it observes:
81,496 of 118,398 findings got a new row in one 15-minute window. Versions change every sync;
content seldom does.

## Decision

The engine process holds a projection of the current row of every finding, keyed by
`(source, id)`, with its version (`synced_at`) and the columns scoring reads, taken from one row
(`argMax(tuple(...), synced_at)`), packed, within a byte budget. ClickHouse stays the source of truth.

1. **ClickHouse names the version.** A page reads, with read-own-writes, `id`, `max(synced_at)` and
   `first_detected_at` of its findings, and their `finding_enrichment` outputs.
2. **The projection supplies the content of exactly that version.** A row is served only for an
   exact `(source, id, synced_at)` match; anything else is a miss, hydrated from ClickHouse as
   today. `Upsert`, the only production writer, keeps one row per identity per call and never
   repeats a `synced_at` for one repo, one per process (`TestUpsertVersionsNeverRepeat`), so a
   version names one row and a stale projection costs bytes, never a wrong score.
3. **Build in pages, in place.** By source in `(source, id)` key order, 4,096 findings a page with
   in-order aggregation, rows stamped with the build's generation and older ones dropped at the end:
   no single `GROUP BY` over the table (578 MB of ClickHouse memory today, about 5.8 GB at 10x) and
   no second copy. A whole build runs at start, on a projection schema change, and daily.
4. **Refresh by delta, watermarked by ClickHouse's clock.** `synced_at` is a writer's clock taken
   before an insert that may take its 5-minute write budget, so `max(synced_at)` is never the
   watermark: each read records ClickHouse's `now64(9)` and the next starts from it minus an overlap.
   A tail read with 15 seconds of overlap runs when a request names a version that is not held and
   is newer than the held one, at most once per 2 seconds and per 20 times its own duration; a
   catch-up read with 6 minutes of overlap runs every 5 minutes. ClickHouse migration 00015 adds a
   `minmax` index on `synced_at`, since the table has no key or partition to prune that read by.
5. **One RPC per page,** `POST /internal/graph/finding-state`, at most 128, on the enrich-context
   lane; a page that sees it fail does not call again. In process where the graph is. Metrics name
   the engine and its generation. No new configuration.
6. **Budget the peak, evict deterministically.** About 550 bytes a finding, plus `title` and
   `description` for supply-chain package findings (their advisory platform is read from them):
   about 110 MB today and 1.1 GB at 10x. The budget, an eighth of the process's memory limit, covers
   the rows plus one build page and one delta. Findings are held in units of a source and a leading
   id digit, admitted in a fixed order, so the same estate always holds the same findings.
7. **`finding_enrichment` is read, not projected,** and rebuilt with `index_granularity = 256` so a
   page's read stays under 1 MB at any size (about 4 MB today, about 13 MB at 10x otherwise).

The full design, measurements and failure modes are in
[architecture-scaling.md](../architecture-scaling.md#enrich-state-in-memory).

## Alternatives

- **The sync write path updates the projection.** Syncs run in other processes and the engines
  are replicas, so every write must reach every replica, and every other writer needs the same hook.
  A missed write is silent staleness. Rejected.
- **A watermark refresh alone, trusted by the page.** The page cannot know the projection has seen
  the sync's write without asking ClickHouse. Kept only as the refresh that raises the hit rate.
- **The watermark as `max(synced_at)`.** A fast-clock writer would move it past rows still in
  flight, which would then never be read. Rejected for ClickHouse's own clock with an overlap.
- **Per-column `argMax` in the build.** Two versions with one `synced_at` could mix columns of two
  rows; one tuple keeps a row whole.
- **Project the enrichment outputs.** Every enrich worker writes them from any process; a page
  could not know a projected output is current without the read it replaces. Smaller granules
  shrink that read instead.
- **Smaller `findings` granules.** Cuts every narrow read, but needs a rebuild of the largest table
  and still grows with it. Complementary.

## Consequences

- A page's ClickHouse bytes grow with the page, plus the `findings` version read, which still grows
  with the source (about 15 MB a page at 10x instead of about 600).
- Following the writes costs about 1.3 MB/s of ClickHouse reads per engine today (each written row
  read about 10 times by the two deltas), against 59 MB/s of page hydrates.
- The engine's memory grows by the budget. A replica that is building or over budget only costs
  reads, never correctness.
- Not built yet beyond the groundwork listed in the design.
