# Graph engine regression suite

The graph engine is first-party Go ([ADR 101](adr/101-native-graph-engine.md)), so its
answers are pinned by a regression suite: every query the product ships, a seeded set of
generated queries, the dialect's pinned quirks and the graphstore Service's answers run
over fixed graphs and are checked against golden answers committed in
`internal/app/graphstore/testdata/golden/*.json`. A change that moves any answer fails the
ordinary unit suite. It replaces the differential harness that compared the native engine with its
predecessor (ADR 095) until that engine was removed;
each golden answer was first checked against it.

## What it checks

| Test | What it pins |
| --- | --- |
| `TestGraphRegression_Corpus` | Every query in `internal/cypher/testdata/corpus/`: named queries, examples, frontend and DSPM queries, NL-prompt answers and the catalogue questions. Each runs on the caller-supplied Cypher lane with its parameters written in, and one with `$parameters` also runs on the trusted lane with them bound as typed values. |
| `TestGraphRegression_Generated` | Seeded, schema-aware random queries (`internal/testutil/graphparity`), each with its own golden answer. |
| `TestGraphRegression_Pinned` | The dialect's measured quirks, gaps, functions and time handling (`regression_{quirks,gaps,funcs,time}_test.go`), run on the fixture graph. |
| `TestGraphRegression_ParamWidths` | A trusted parameter keeps its Go width as its type, with the casts and column names that follow. |
| `TestGraphRegression_Service` | A full node and rel scan and the battery of Service and `/internal/graph/*` RPC answers, after the load, an in-place score refresh and an in-place signal refresh. |
| `TestSavedQueryDetectionKeys`, `TestGraphAnswers` (`cmd/graph`) | The saved-query detection keys of every corpus query, byte for byte, and the propagated risk scores, internet hops and blast radius (`cmd/graph/testdata/golden`). |
| `TestDeviation_*`, `TestInterruptMidRun` | The deliberate deviations listed in ADR 101 (an exact `LIMIT`, `* ACYCLIC` walks that repeat no node, a TIMESTAMP's UTC offset applied, `* ALL SHORTEST` to no node), and that a running query stops with the right error class when it is cancelled or times out. |

The queries run over four worlds: a hand-written fixture, a seeded synthetic graph over
every label and loaded relationship, the same synthetic graph loaded through the Service's
sync, and a larger synthetic graph. `-short` skips the larger one.

A golden answer is the error class and message, or the columns, the row count and a hash
of the rows in the order returned (the engine's order is deterministic for one graph). A
query whose rows depend on the clock or chance (`random()`, `current_date()`, …) pins
only its class and columns, and the registry fingerprint (`SchemaVersion`) is masked, so
a registry change does not move every answer that prints it.

## Running it and updating the goldens

```sh
go test ./internal/app/graphstore/ -run 'TestGraphRegression|TestDeviation|TestInterruptMidRun' -count=1
go test ./cmd/graph/ -run 'TestSavedQueryDetectionKeys|TestGraphAnswers' -count=1
```

When a change is meant to move an answer, rewrite the goldens and commit them with the
change:

```sh
go test ./internal/app/graphstore/ -run TestGraphRegression -update-golden
go test ./cmd/graph/ -run 'TestSavedQueryDetectionKeys|TestGraphAnswers' -update-golden
```

A golden diff is a behaviour change to review, not noise: a changed detection key makes a
scheduled detection fire again, and a changed corpus answer changes what a saved query or
the UI shows.

| Variable | Effect |
| --- | --- |
| `GRAPH_PARITY_CORPUS` | Extra corpus files, as a path list. They run but are not golden. |
| `GRAPH_PARITY_BENCH=430k` | Adds the 430k-node size to `BenchmarkEngineCorpus`. |

## Benchmark

`BenchmarkEngineCorpus` replays the whole corpus over a synthetic graph and reports the
p50/p95 latency, the load time and the Go heap the loaded graph holds:

```sh
go test ./internal/app/graphstore/ -run '^$' -bench BenchmarkEngineCorpus -benchtime 1x
GRAPH_PARITY_BENCH=430k go test ./internal/app/graphstore/ -run '^$' -bench BenchmarkEngineCorpus -benchtime 1x
```

Measured when the native engine replaced the former one:

| Nodes | Engine | p50 | p95 | Load | Go heap |
| --- | --- | --- | --- | --- | --- |
| 100k | former (ADR 095) | 3.915 ms | 20.25 ms | 0.279 s | — |
| 100k | native | 0.975 ms | 2.334 ms | 0.106 s | 21.6 MiB |
| 430k | former (ADR 095) | 7.599 ms | 28.36 ms | 0.99 s | — |
| 430k | native | 3.816 ms | 10.14 ms | 0.539 s | 88.4 MiB |

## Adding your saved queries

To check your own saved queries against the engine, export them from a running
deployment and drop the file into the corpus:

```sh
docker compose exec serve /graph savedquery export --scrub > internal/cypher/testdata/corpus/saved/mine.cypher
```

`--scrub` is required. Every email address in a string literal becomes
`'user-N@example.invalid'`, and every other literal becomes `'id-N'` unless it is a
schema word (a label, relationship, edge or asset type, or enum value), a plain word of
letters and spaces, or a snake_case name such as `ec2_instance`. The same value gets the
same placeholder throughout the export.
Query names and descriptions are not exported. The `saved/` directory is gitignored, so
its queries run with the corpus but have no golden answers.
