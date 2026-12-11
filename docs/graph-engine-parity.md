# Graph engine parity harness

The native graph engine replaces EngineDB only when it gives the same answers
([ADR 101](adr/101-native-graph-engine.md)). The differential harness runs both engines
over the same graphs and fails on any difference. It is ordinary Go tests, and the
`graph engine parity harness` CI job runs them at full size on the `native-graph-engine`
branch and on pull requests that touch graph code.

## What it compares

| Test | What runs on both engines |
| --- | --- |
| `TestEngineParity_Corpus` | Every query in `internal/cypher/testdata/corpus/`: named queries, examples, frontend and DSPM queries, NL-prompt answers and the catalogue questions. Each runs on the caller-supplied Cypher lane, and one with `$parameters` also runs on the trusted lane with them bound as typed values. |
| `TestEngineParity_Generated` | A few thousand seeded, schema-aware random queries (`internal/testutil/graphparity`). Each divergence is shrunk to a minimal query. |
| `TestEngineParity_Service` | A full node scan, every Service answer and every `/internal/graph/*` RPC response, after the load, an in-place score refresh and an in-place signal refresh. |
| `TestEngineParity_ServiceQueries` | Every query graphstore builds itself (seed, neighbours, blast hops, node counts, signals, package hosts), through an engine that runs each one on both. |
| `TestSavedQueryDetectionKeys_EngineParity` | The saved-query detection keys of every corpus query, byte for byte. |
| `TestGraphAnswers_EngineParity` | Propagated risk scores, internet hops and blast radius. |
| `TestParity_InterruptMidRun` | A running query stops with the same error class when it is cancelled or times out. |

The graphs are a hand-written fixture, a seeded synthetic graph over every label and
loaded relationship, the same synthetic graph loaded through `SyncFromSources`, and a
larger synthetic graph. `-short` skips the larger one.

The comparison rules are in the ADR. In short: cells compare by value and Go type and
JSON encoding; rows compare as a multiset unless the query orders them; a `LIMIT` is
checked against the unlimited result; `collect()` compares without order unless an
`ORDER BY` comes before it; a single shortest path compares by length and endpoints. A
query that hits the timeout or fills memory on either engine is counted, not compared:
latency is `BenchmarkEngineCorpus`'s job.

## Known gaps and deviations

`internal/app/graphstore/parity_quarantine_test.go` has two lists, each entry with a
minimal repro:

- `parityGaps`: open divergences, where the native engine still has to change. It is
  empty at present.
- `parityDeviations`: divergences decided in the native engine's favour. Four are
  The graph engine bugs the native engine does not copy. In the other two the native engine keeps
  openCypher's answer: `x CONTAINS ''` is true, and `label()` of a NULL is NULL. The
  other deviations are pinned in `parity_deviation_test.go` and the
  `TestEngineParity_*Deviation` tests: the graph engine's LIMIT overrun, ACYCLIC walks that
  repeat a node, and a TIMESTAMP's ignored UTC offset.

A generated query that matches an entry in either list does not fail.
`TestEngineParity_Quarantine` checks that every repro still diverges, so a fix or a
The graph engine change fails it until the entry is deleted. `GRAPH_PARITY_QUARANTINE=strict`
fails on every open gap. The deviations stay pinned.

## Running it

```sh
go test ./internal/app/graphstore -run 'EngineParity|^TestParity' -count=1
go test ./cmd/graph -run 'DetectionKeys|GraphAnswers' -count=1
```

| Variable | Effect |
| --- | --- |
| `GRAPH_PARITY_QUERIES` | Generated queries per graph (default 1500, 300 under `-short`). |
| `GRAPH_PARITY_CORPUS` | Extra corpus files, as a path list. |
| `GRAPH_PARITY_REPORT_DIR` | Directory each divergence is appended to (CI uploads it). |
| `GRAPH_PARITY_TRACE` | Print each query before it runs. liblbug can crash the test process, and the last query printed is the one that crashed it. |
| `GRAPH_PARITY_BENCH=430k` | Adds the 430k-node size to `BenchmarkEngineCorpus`. |

Latency and memory at 100k nodes, one shot:

```sh
go test ./internal/app/graphstore -run NONE -bench EngineCorpus -benchtime 1x
```

## Adding your saved queries

Saved queries are part of the contract: a detection that ran on the graph engine must give the
same answer on the native engine. To test your own, export them from a running
deployment and drop the file into the harness:

```sh
docker compose exec serve /graph savedquery export --scrub > internal/cypher/testdata/corpus/saved/mine.cypher
```

`--scrub` is required. Every email address in a string literal becomes
`'user-N@example.invalid'`, and every other literal becomes `'id-N'` unless it is a
schema word (a label, relationship, edge or asset type, or enum value), a plain word of
letters and spaces, or a snake_case name such as `ec2_instance`. The same value gets the
same placeholder throughout the export.
Query names and descriptions are not exported. The `saved/` directory is gitignored.
The harness reads it, and any file named in `GRAPH_PARITY_CORPUS`, together with the
committed corpus.
