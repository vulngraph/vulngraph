# ADR 115 — Enrich state in memory: ClickHouse names the version, the projection supplies its content

**Status:** proposed (2026-12-26) · alongside ADR 095 (the graph engine) and ADR 071 (engine memory)

## Context

An enrich page (up to 128 findings) hydrates its findings from ClickHouse with read-own-writes, so
it scores the row the sync just wrote. The hydrate reads every column, and `findings` keeps
8,192-row granules ordered by `(source, id)`. A page's ids are hashes, so they land in most
granules of their source, and the page decodes those granules whole: a production `vm_vuln` page
of 52 findings read 80.6 MB. A page's bytes therefore grow with its source, not with the page. At
10 times today's estate (about 2 million findings) a page would read roughly 560 MB.

Measured after #417 (production, 13:23 to 13:37 UTC on 2026-12-26, 13,284 findings scored), the
enrich path read 16.1 MB and 65 CPU ms of ClickHouse per scored finding. The largest part, 7.0 MB,
was the drift check counting a package's privesc findings once per finding; that is fixed in the
same change as this ADR, by reading the drift check's graph inputs per page as enrich pages do. The
hydrates were most of the rest: 3.9 MB (`BySourceIDs`), 3.1 MB (`ByIDs`, mostly outside the page)
and 0.2 MB (`Get`).

The engine already holds a disposable projection of ClickHouse (the graph), rebuilt on every
correlate sweep and served to remote enrich workers over `POST /internal/graph/enrich-context`.

## Decision

The engine process also holds a projection of every current `findings` row: its version
(`synced_at`) and the columns scoring reads, packed, within a byte budget. ClickHouse stays the
source of truth.

1. **ClickHouse names the version.** A page reads, with read-own-writes, `id`, `max(synced_at)`
   and `first_detected_at` of its findings and their `finding_enrichment` outputs: 6.6 MB for the
   page above instead of 80.6.
2. **The projection supplies the content of exactly that version.** The page asks for the
   `(id, synced_at)` pairs; a row is served only on an exact match. Anything else is a miss, and
   misses are hydrated from ClickHouse as today. A version's content never changes (any change is a
   new row with a new `synced_at`), so a stale projection costs bytes, never a wrong score.
3. **Rebuild and refresh.** Rebuilt whole with each graph sync; refreshed on demand by one shared
   delta read, `synced_at > watermark - 2 minutes`, when a request names a newer version (measured:
   0.34 MB for 120 seconds of writes).
4. **One RPC per page,** `POST /internal/graph/finding-state`, at most 128 pairs, on the
   enrich-context lane with its bounds and fallbacks; in process where the graph is. No new
   configuration.
5. **Memory.** About 540 bytes a finding, plus `title` and `description` for supply-chain package
   findings only (their advisory platform is read from them): about 108 MB today, about 1.8 GB at
   10x. The budget defaults to an eighth of the process's memory limit (1 GiB on an 8 GB engine
   task); a finding past it is a miss.

The full design, measurements and failure modes are in
[architecture-scaling.md](../architecture-scaling.md#enrich-state-in-memory).

## Alternatives

- **The sync write path updates the projection.** Syncs run in other processes and the engines
  are replicas, so every write must reach every replica, and every other writer of `findings`
  (resolution, purge) needs the same hook. A missed write is silent staleness. Rejected.
- **A watermark refresh alone, trusted by the page.** The page cannot know the projection has seen
  the sync's write without asking ClickHouse; scoring a superseded row is the degraded-input bug
  this repo guards against. Kept only as the refresh that raises the hit rate.
- **Hold `finding_enrichment` outputs too.** Every enrich worker writes them, from any process;
  holding them would bring back the write-path problem. They are narrow, so they stay a read.
- **Smaller granules** (see "Smaller `findings` granules"). Cuts every narrow read too, but needs a
  table rebuild and still grows with the table. Complementary, not a substitute.
- **A generic cache in the worker.** Each enrich worker would hold its own copy and rebuild it; the
  engine already rebuilds from ClickHouse on a schedule, so the projection lives there.

## Consequences

- A page's ClickHouse bytes grow with the page, plus the narrow version read that still grows
  with the source (about 30 MB a page at 10x instead of about 560).
- The engine's memory grows by the budget. A replica that is building or over budget only costs
  reads, never correctness.
- Not built yet. The remaining steps are listed in the design.
