# Invariant suite

The invariant suite checks that every read surface Vulngraph offers (each
read-only MCP tool and each REST `GET`) tells the truth about what it measured.
A count of 0 on an asset whose inventory could not be read must say so, a count
cut at a cap must say it is a floor, and two surfaces that answer the same
question must give the same answer. [ADR 118](adr/118-invariant-suite.md) records
the design.

It has two halves:

- **Static checks**, in `go test ./...`, run on every pull request, forks
  included. They need nothing but the repository.
- **The integration suite**, `TestInvariantSuite` in `cmd/graph`, runs the
  production worker and serve in one process against a scripted estate. It runs
  in CI's `invariants` job in the merge queue and on `main`.

## Run it locally

You need the repository's own `docker compose` stack and Go. The suite uses no
cloud account, token or paid API. Every external call goes to a loopback
fixture: the collectors, the AWS Organizations listing, the OSV advisory API and
the container registries are all scripted (`cmd/graph/seams.go`).

```sh
docker compose up -d --wait
go run ./cmd/graph migrate
INVARIANT_SUITE=1 \
TEST_DATABASE_URL='postgres://graph:graph@localhost:5432/graph?sslmode=disable' \
TEST_CLICKHOUSE_URL='clickhouse://graph:graph@localhost:9000/graph' \
TEST_CLICKHOUSE_ADMIN_URL='clickhouse://graph:graph@localhost:9000/graph' \
INVARIANT_REPORT_DIR=/tmp/invariants \
go test -tags=integration ./cmd/graph -run '^TestInvariantSuite$' -count=1 -timeout=25m -v
```

The suite creates, migrates and drops its own Postgres and ClickHouse
databases, so it does not touch your development data. It writes:

- `invariant-report.json` (INVARIANT_REPORT): every check, its status and why it
  failed.
- `rest-responses-sweep1.json` and `rest-responses-sweep2.json`: every REST
  response the session read, for the frontend checks.
- `mcp-responses-*.json`: the same for MCP.

The static half alone is `go test ./internal/invariants/...`.

## What it checks

| Check | Question |
|---|---|
| K1 | A 0 or `[]` on a degraded subject: does a companion field say it was not measured? |
| K2 | A count on a subject whose count is a floor: does a companion say lower bound? |
| K3 | On a clean twin: does every companion say measured? |
| K4 | Static: is every number and list a surface returns classified in `knownness.yaml`? |
| P | Do two surfaces that answer the same question agree (`parity.yaml`)? |
| C1, C2 | Over a cap, does every surface say so? At it, does none? (`caps.yaml`) |
| D4 | Does every open finding's resource page open? |
| O | The estate's named facts, such as no internet edge through a group that admits only itself. |
| E | Did a read fail with a server error? |

Each check reads `GET /api/graph/status` before and after. If the graph was
rebuilt in between, the check runs once more, and a second rebuild fails it.

## Classify a new field in knownness.yaml

When you add a number or a list to a `GET` response schema, or a key to a read
tool's result, K4 fails until it is classified. Run:

```sh
go test ./internal/invariants -run TestK4 -update
```

The heuristic writes a proposal with `proposed: true`. Review it and pick one
of these classes:

- `exact`: the value is always a measurement, and 0 means none.
- `flagged`: a companion field says whether it was measured. Give the
  `companion` path (with `[*]` for list items), its `mode` and the `dimension`
  it depends on (`inventory`, `advisory`, `graph`, `scan`, `decisions`,
  `kubernetes`, `collection`). The modes are `known` (a bool, true means
  measured), `lower_bound` (a bool, true means a floor), `complete` (a bool, true
  means every input was read), `unknown_reason` (a string, non-empty means
  not measured), `enum_known` (one of `known_values` means measured),
  `inverted_bool` (true means not measured), `nonempty_means_known` and
  `count_zero_means_known`.
  For a separate lower-bound flag, add `floor` and optionally `floor_mode`
  (`lower_bound`, the default, or `complete`). Set `null_is_unknown: true`
  when a null value itself means not measured.
- `exempt`: not checked. Give a `reason`.

Then delete `proposed: true`. For an MCP tool, K4 reads the key paths from
`internal/invariants/testdata/mcp_keypaths.json`. Regenerate it by running the
integration suite with `INVARIANT_UPDATE_SNAPSHOT=1`.

Four optional MCP paths also have seeded unit cases: `TestListAssets_ScanPartialEmptyPageSaysKeepPaging`
uses a bounded partial asset scan, `TestSearchKnowledge_TruncationIsOnTheWire` uses a truncated
knowledge read, `TestInvestigateResource_FullFindingsWithoutCountAreLowerBound` fills the
findings page without a counter, and `TestInvestigateResource_UnreadableSkillsAreNotNoSkills`
fails the skills read. Run them with `go test ./internal/app/mcp -run
'Test(ListAssets_ScanPartial|SearchKnowledge_Truncation|InvestigateResource_FullFindings|InvestigateResource_UnreadableSkills)'`.

A field that can come from a degraded read but has no companion on the wire
is a missing-flag bug, not an `exact` value. Leave it `class: exact` with
`proposed: true` until the surface gains a flag, so the count the K4 test logs
is the number of open gaps. An `omitempty` companion must be present in the
recorded MCP snapshot before K4 can check it.

## Add a parity row

A tool whose description says "as GET /api/X" gets a generated row. Run
`go test ./internal/invariants -run TestParity -update` to add it. If both sides
need an argument (a required id, the same filter), add `args` to the row by
hand; `-update` keeps them. The row's `arg_gaps` lists the route's query
parameters the tool does not take. The guard fails when that list changes, so a
filter added to one side shows up.

For any other pair, add a row above the generated-rows marker in
`internal/invariants/parity.yaml`. Give its two calls, the paths to compare,
`rel` (`eq`, `set_eq` with a `key`, `subset`, or `eq_unless_lower_bound`) and the
`caller`. A check that compares a surface with a fact, not with another surface,
is a `relational` row whose `check` names a function in
`cmd/graph/invariants_checks_integration_test.go`.

## Add a manifest subject

The scripted estate is in `internal/invariants/estate`. To add a subject:

1. Emit it from the scripted collector (`estate.go`), shaped like the real
   collector's output. Use placeholders only: accounts `111111111111` and
   `222222222222`, the `acme` organisation, `example.com` hosts.
2. Add it to `manifest.yaml` with what is `degraded` for it, which counts are a
   `lower_bound`, the `unknown_fields` that must not read as measured, and its
   clean `twin` (or a `twin_reason` when none can exist).
3. If it carries a named fact, add an `oracle` entry and its check in
   `cmd/graph/invariants_caps_integration_test.go`.

`go test ./internal/invariants/estate` checks that every subject is emitted and
has a twin.

## Exemptions and expected failures

`internal/invariants/exempt.yaml` holds both. Every entry has an `id`, a
`reason` and an `expires_at`. An expired entry fails the static check, so nothing
stays excused by default.

- **An exemption** excuses a failing check, for a reason such as "this surface
  is being retired".
- **An expected failure** (`expected_fail: audit9-b`) names the fix the check is
  waiting for. The check still runs and must still fail. When the fix lands, the
  check passes, the suite reports `unexpected_pass` and fails, and you delete the
  entry in the same change as the fix. An expected failure never hides a
  regression in a check that was passing.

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
