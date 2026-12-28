# Invariant suite

## Corpus

The invariant suite replays recorded real-world data. Tests read only the
checked-in files: no network, accounts or secrets. `go test` and
`bun`/`vitest` are all a contributor needs.

### OSV advisories (`internal/invariants/corpus/`)

| File | What it holds |
|---|---|
| `querybatch.jsonl.gz` | OSV.dev's own `/v1/querybatch` answers (request key → advisory ids, every page) for each recorded package version, plus name-only answers (first page) for `Known` |
| `vulns.jsonl.gz` | the `/v1/vulns/{id}` documents those answers name, trimmed to the fields `osv.ParseVuln` reads |
| `MANIFEST.json` | the licence table and, per record, its source, licence, recording date, upstream `modified` time, original link and the fields removed |
| `NOTICE` | attribution and licence terms |

The recording covers openssl, glibc, brotli (libbrotli1), sqlite3, curl and
zlib on Debian 11 and 12, and their RHEL 9 binaries plus the RHEL 9 kernel.
Debian is asked by source package (libc6 → glibc), as `osv.QueryFor` asks it.

Only sources licensed for redistribution in an Apache-2.0 repository are
recorded: Debian (converted by OSV.dev) and Red Hat, both CC BY 4.0. Ubuntu
(CC BY-SA 4.0), Alpine (CC BY-SA 4.0) and Chainguard/Wolfi (CC BY-NC-ND) are
left out. The recorder refuses any advisory from a source not in
`corpus.Sources`.

`corpus.Load()` reads the recording, and `(*Corpus).Handler()` serves it on
OSV's routes for the real `osv.Client`
(`httptest.NewServer(c.Handler())`, then `osv.NewFixtureClient` in
integration builds). A query or advisory that was not recorded is an error
(500 or 404), never an empty answer. `internal/intel/osv/corpus_replay_test.go`
replays it on every PR.

To re-record, which is manual and never part of CI:

```sh
go run ./cmd/osv-corpus-record -out internal/invariants/corpus
```

The recorder asks only for the generic packages in
`cmd/osv-corpus-record/plan.go`. It checks that every planned version is
named by a record it read, and that `osv` reads each trimmed record exactly
as it reads the original. A re-recording changes the facts the replay test
asserts, so update those assertions in the same change, and say why.

### Image layouts (`internal/invariants/corpus/images/`)

Each `images/<name>/layout.json` records one public base image
(debian:12-slim, debian:11-slim, ubuntu:24.04, ubi9-minimal): its digest,
licence and origin, the layer list with compressed and uncompressed sizes,
and the OS package-database files (os-release, dpkg status, rpmdb) that
`pkginventory` reads. No layer blob is kept. A dpkg status keeps only
Package, Version, Source and Status. An rpmdb keeps only its Packages table,
with each header holding NAME, VERSION, RELEASE, EPOCH, ARCH and SOURCERPM.
`debian-12-slim-oversized-base` is synthetic: its base layer is declared past
the image reader's 4 GiB stream budget, so a walk never reaches os-release.
`Layout.LayerTar(i)` rebuilds a layer's recorded files as a tar.

To re-record (needs the `sqlite3` command-line tool):

```sh
go run ./cmd/image-layout-record -out internal/invariants/corpus/images
```

### Frontend render fixtures (`frontend/src/test/invariants/fixtures/`)

Each scenario directory holds one JSON response per GET route, named for the
route: path segments joined by `.`, then optional `@`-joined query pairs
sorted by key (`GET /api/drift/view?since=24h&exposed=true` →
`api.drift.view@exposed=true&since=24h.json`). A request is answered by the
file naming the most of its parameters. A GET on a recorded route that no
file matches gets a 500. `fixtures.contract.test.ts` checks that every name
is canonical and is a GET route of `openapi/`.

The fixtures are handcrafted for now. The harness replaces them by writing
the responses it records from a running instance into
`frontend/src/test/invariants/fixtures/<scenario>/` under the same names,
replacing the whole scenario directory. The checks in `invariants.test.tsx`
read whatever is there.
