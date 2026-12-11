# ADR 101 — Replace LadybugDB with a native Go graph engine

**Status:** accepted (2026-12-11). Supersedes [ADR 095](095-upstream-ladybugdb.md).

## Context

The in-memory graph is linked from a prebuilt LadybugDB (`liblbug`, a young Kùzu fork)
through cgo (ADR 095). The engine is a disposable projection: ClickHouse is the source of
truth, the worker rebuilds the graph every correlate sweep, and nothing is stored in it that
ClickHouse cannot reproduce. Linking it has costs that no longer pay for themselves:

- **cgo in the core.** A cgo build stage, `scripts/fetch-ladybug.sh`, four supported library
  platforms, OpenSSL 3 at runtime, and a binding (`internal/graphdb/ladybug`) whose value
  conversion and resource handling the project owns. Binding bugs have shipped (leaked
  parameter strings, truncated blobs, result conversion without a size bound).
- **Fork risk.** One young fork, mostly one maintainer, releasing every few weeks. Every
  upgrade is a pinned library, a new header, a `SchemaVersion` bump and a round of crash-shape
  probes.
- **Memory.** About 23 KiB per node at the deployed scale, so the 430k-node ceiling
  (`NodeBudget`) needs roughly 10 GB, and the serve replica (`SERVE_LADYBUG_ENABLED`) doubles it.
- **Little of the engine is used.** BFS, reach, blast adjacency and the load digest are already
  Go over the load set (`graphstore/{bfs,reach,blast_adjacency,loaddigest}.go`). The engine runs
  a modest Cypher subset: MATCH chains, WHERE, ORDER BY, SKIP/LIMIT, `$params`, rel
  alternation and inline maps, a few OPTIONAL MATCH, WITH and aggregates, UNWIND,
  `NOT (pattern)`, `ORDER BY CASE`, one `*1..3` and one Kùzu `* SHORTEST`. It also stores the
  computed node columns and serves reads.

Rejected: a graph layer on Postgres (properties as jsonb with text-only indexes, so the `score`
and `has_kev` filters most named queries use would be unindexed; MVCC bloat from a full
refresh every sweep; no CASE; a new storage tier) and translating Cypher to ClickHouse SQL
(one round trip per hop, and the post-BFS scores would need a ClickHouse home, which reverses
`TestNoGraphNodesWriter`).

## Decision

1. **A native in-memory projection.** `internal/graphmem` holds an immutable snapshot built
   from the existing load set (`node_rows.go` and the `copy_load.go` inputs) every sweep:
   per-label typed columns declared in `internal/graphschema`, an id index, and adjacency per
   rel type in both directions with rel property columns. A score or signal refresh builds new
   column arrays and swaps a pointer, so a query always sees one consistent generation. The
   model is unchanged: ClickHouse is the source of truth and the projection is disposable.
2. **A hand-written, read-only Cypher parser.** `internal/cypher` is a lexer and
   recursive-descent parser to an AST, plus a schema checker against the registry. The grammar
   has no write clauses, so read-only holds by construction. Errors carry positions and "did
   you mean" hints. No new dependencies. The lexer and the reserved-word list follow the
   reference grammar, `src/antlr4/Cypher.g4` and `keywords.txt` of LadybugDB v0.22.3
   (https://github.com/LadybugDB/ladybug/blob/v0.22.3/src/antlr4/Cypher.g4), so saved
   queries written for the former engine lex the same way.
3. **An executor that keeps today's limits.** A logical plan (scan, expand, bounded
   variable-length expand, shortest path, filter, optional, project, aggregate, unwind, sort,
   skip/limit) runs under the existing budgets: `HardBudget`/`DefaultBudget`, the
   `cypherMaxPathDepth` cap of 6, the result conversion budget and the context timeouts.
4. **Behind one interface.** `graphstore` reaches its engine only through an engine-neutral
   interface (load, in-place column refresh, query lanes, stats, close) with engine-neutral
   result values. Ladybug is its first implementation; the native engine is the second.
5. **Topology.** The worker builds and serves the graph over the existing `/internal/graph/*`
   RPC, the snapshot held behind an `atomic.Pointer`. The serve replica is retired. Serve can
   build its own copy later from the same code if RPC latency ever matters.

### The "Vulngraph Cypher" contract

The supported dialect is Ladybug's dialect as Vulngraph uses it today, Kùzu forms included,
so every saved query, named query, example, frontend query and DSPM query keeps working
unchanged:

- `* SHORTEST a..b` on a relationship pattern, and bounded `*a..b` paths up to depth 6;
- boolean node flags are `INT32` and compared `= 1`;
- the SSO label is written `` `Group` `` (a bare `Group` is a parse error, as now);
- the same reserved words, function names, `label()`/`type()`, `count`/`collect` and `CASE`
  forms the corpus uses.

#### What Ladybug accepts that the native engine does not

The native engine accepts everything in the Cypher dialect that Ladybug accepts,
except the following. Each is rejected as an invalid query, and the error names
ADR 101:

- functions over types the graph projection does not hold:
  - MAP: `map`, `map_keys`, `map_values`, `map_extract`, `element_at`
  - fixed-size ARRAY: `array_value`, `array_distance`, `array_cosine_similarity`,
    `array_dot_product`, `array_inner_product`, `array_squared_distance`,
    `array_cross_product`
  - UUID: `uuid`, `to_uuid`, `gen_random_uuid`
  - BLOB: `blob`, `to_blob`, `encode`, `decode`, `octet_length`
  - UNION: `union_value`, `union_tag`, `union_extract`
  - sequences: `nextval`, `currval`
- `hash` (Kùzu's own hash variant), `setseed`, `time_bucket`, `histogram`,
  `offset`, `rowid`, and `cost` (meaningful only for weighted paths, which are
  refused as below)

Two features are rejected by both engines on this schema, with the same messages:

- `* WSHORTEST` and `* ALL WSHORTEST`. Every rel property is a STRING, and Ladybug
  weights paths only by a numeric property.
- openCypher's `shortestPath()` and `allShortestPaths()`, which Ladybug's grammar
  does not have.

#### Deliberate deviations

These queries run on both engines. The native engine returns a different answer
on purpose:

- where Ladybug returns wrong data:
  - `* ACYCLIC` walks repeat a node on Ladybug.
  - A final LIMIT over a factorised result returns more than LIMIT rows.
  - A WHERE inside a multi-hop MATCH is misapplied.
  - An undirected rel's inline property map is dropped when a WHERE is present.
  - ORDER BY a constant with SKIP returns no rows.
  - SKIP with LIMIT over a multi-hop MATCH returns too few rows.
  - A TIMESTAMP's UTC offset is parsed and then ignored.
  - A projecting recursive filter pads the nodes of a path with NULL keys.
  - `list_any_value([])` is 0; the native engine returns NULL.
  - `SUM` of an unsigned parameter returns a row the binding cannot read.
- where the native engine keeps openCypher's answer: `x CONTAINS ''` is true, and
  `label()` of a NULL is NULL.
- where Ladybug crashes the process or fails an internal assertion:
  - some join hints
  - `list_position(…, NULL)`
  - `* ALL SHORTEST` to no node
  - `date_part` of an INTERVAL by a part other than year, month, day, hour or
    minute

  The native engine answers these, or rejects them with an error.

The harness pins each deviation (`docs/graph-engine-parity.md`).

### The parity contract

The native engine replaces Ladybug only when it matches it on all of the following, over the
same fixture graphs:

- **Query results**: rows, nodes and edges, with the comparison rules below.
- **Errors by class**: rejection (caller's 400), timeout, engine failure, and the read-only
  refusal. The same queries succeed and fail.
- **Node columns after load and after refresh**: `score`, `internet_hops`, `exposed`, the
  signal rollup columns and the data signals (`encrypted`, `public`, `public_tier`, the
  certificate columns).
- **RPC responses**: seed, neighbors, stats, health and queries.
- **Graph answers**: blast radius (count and graph), reach, propagated scores, internet hops.
- **Saved-query detection keys** from `cmd/graph/savedquery_wire.go`, byte-identical, so a
  scheduled detection does not re-fire on the switch.
- **Limits**: budgets and truncation flags, the depth cap and timeouts.
- **Performance**: latency no worse than Ladybug at 100k and 430k nodes, memory within
  `NodeBudget`'s deployed limit, and warm-start time measured and reported.

### How parity is proven

There is no live deployment to shadow before merge, so the shadow mode in the original plan is
replaced by:

- **A differential harness** in CI that runs both engines on the same graphs: the copy-load
  scale fixtures and a seeded synthetic graph covering every label and loaded rel.
- **A corpus** of every named query, example, frontend and DSPM query, every NL-prompt
  example, scrubbed exported saved queries, and a schema-aware random generator over the
  subset. Nodes compare by id, rels by `(type, src, dst, props)`, paths as ordered id lists;
  numbers normalise to int64/float64 and NULL equals NULL; rows without ORDER BY compare as
  multisets; ORDER BY compares the sort-key sequence, with ties as multisets; LIMIT without
  ORDER BY compares counts and membership; shortest paths compare length and validity.
- **Scale fixtures** for the latency and memory numbers.

Any difference fails CI. Ladybug stays in the branch until the harness is clean and is deleted
in the same pull request.

## Consequences

- No cgo anywhere: no fetch script, no library pin, no OpenSSL runtime dependency, and one
  `go build` for every platform.
- Engine fixes are ordinary Go changes with ordinary tests. The engine is now the project's to
  maintain, which is why the supported dialect is a contract rather than "whatever Ladybug
  accepts".
- Memory drops to an estimated 300–500 B per node plus 30–50 B per edge, so about 250 MB at the
  ceiling. `NodeBudget` keeps its value and its per-node constant is re-derived from a scale
  test.
- `SchemaVersion` and the PVC snapshot gating lose their Ladybug meaning once Ladybug is gone;
  the registry fingerprint takes the version's place.
- A query the subset does not support is a clear parse or schema error with a hint, not an
  engine-internal message.
- Deleting Ladybug removes `internal/graphdb/ladybug`, `scripts/fetch-ladybug.sh`,
  `licenses/ladybug/`, the cgo Dockerfile stage, the Ladybug-only tests (rewritten onto the
  native engine where they guard behaviour) and the matching docs, NOTICE and guardmutation
  rows.

## Follow-up

Make the dialect more readable once parity holds, not before: `true`/`false` for the flags and
the standard `shortestPath(...)`. During the transition both forms are accepted, so a saved query
written either way keeps running.
