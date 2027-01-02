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
  in CI's `invariants` job when `needs_go_heavy` is true: on pull requests and merge-queue batches
  with relevant changes, and on pushes to `main`.

## Run it locally

You need the repository's own `docker compose` stack and Go. The suite uses no
cloud account, token or paid API. Every external call goes to a loopback
fixture: the collectors, the AWS Organizations listing, the OSV advisory API and
the container registries are all scripted (`cmd/graph/seams.go`).

```sh
docker compose up -d --wait
go run ./cmd/graph migrate
mkdir -p /tmp/invariants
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
| K3 | On a clean twin: do the other subject's named unknown fields and lower-bound dimensions say measured? Unrelated inputs can still be unknown. |
| K4 | Static: is every number and list a surface returns classified in `knownness.yaml`? |
| P | Do two surfaces that answer the same question agree (`parity.yaml`)? |
| C1, C2 | Over a cap, does every surface say so? At it, does none? (`caps.yaml`) |
| D1 | After a sweep that faults in scope S, is nothing in S retired, and is everything retired absent from a listing the sweep claimed complete, or proved gone? |
| D2 | When a resource really is gone, does a later full sweep retire it? |
| D3 | Does each fault class read on the connector as the contract says, on REST and MCP alike? |
| D4 | Does every open finding's resource page open? |
| D5 | Do two identical full sweeps leave findings, assets, drift, claims, fingerprints and decisions as they were? |
| O | The estate's named facts, such as no internet edge through a group that admits only itself. |
| E | Did a read fail with a server error? |
| CK | Static: does each provider's collector keep the collector contract under every fault class (the conformance kit)? |
| C0 | Static: is every bound in the code (`*Limit`, `*Max`, `*Cap`, a `LIMIT ?` read with a +1 probe, a `[:n]` after a length check) seeded or exempt? |
| Q | Static: does a Cypher read of a type the graph holds none of carry the coverage caveat, on every label and comparison? |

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

## Deletion and sweep stability

After the phase 1 checks the suite runs sweeps 3 to 9. A second GitHub
connector (installation 2) is read by the production GitHub collector from
the conformance kit's GitHub fixture, with 55 repositories, so its syncs split
into an installation unit and two repository batches (ADR 117). Installation 1
stays scripted.

| Sweep | What changes |
|---|---|
| 3 | Installation 2 joins. |
| 4, 5 | Nothing: the D5 pair. |
| 6 | Account A's instance listing is refused (403) while a group it lists in full is deleted. Account B's database listing is throttled. One of installation 2's SBOM reads fails with a 5xx. |
| 7 | Account A's instance listing is cut a page in. Account B's sweep runs out of time. One batch of installation 2 lists one repository fewer than the plan did. |
| 8 | Account A's payload is lost after its claims were made. Account B delivers, and one of its instances is really gone. Installation 2 is throttled. |
| 9 | The faulted instance and the dropped repository are really gone, and every listing reads whole. |

The budget scenarios include a completed scope: a budget-only sweep that made no
progress correctly remains partial, rather than reading as in progress.

The scripted AWS collector takes its faults from `estate.Script`
(`internal/invariants/estate/faults.go`): `Fail(account, Fault)` fails the
account's next sweep, and `Remove(ids...)` makes resources really gone. Each
faulted Result reads as the collector contract says a real collector's does,
and the conformance kit checks the real collectors against that same contract.
Installation 2's faults are HTTP faults in the fixture.

Retirement is read from Postgres (`asset_deletions`, `connector_asset_hashes`)
and ClickHouse (the findings' state, fresh `graph_edges`) after each sweep.
The delivery-mismatch count is read from the worker's `/metrics`.

## The conformance kit

`internal/invariants/conformance` holds a fault DSL over httptest protocol
fixtures, and the contract every collector is held to. Each provider runs it
in its own package (`internal/collect/<provider>/conformance_test.go`) on every
pull request, with no database and no network:

```sh
go test ./internal/collect/aws ./internal/collect/github -run Conformance
```

- **The fixtures.** `conformance.AWS` answers every AWS service in its own
  wire protocol (EC2 and query XML, JSON, REST-JSON, REST-XML), with empty
  results except for four paged listings: EC2 instances, GuardDuty findings,
  RDS instances and IAM roles. The whole production AWS collector runs against
  it through `AWS_ENDPOINT_URL`. `conformance.GitHub` serves a GitHub App's
  token exchange, its paged repository listing and each repository's SBOM.
- **The faults.** A `conformance.Faulty` wraps a fixture and fails the
  requests its `Fault`s name (an operation, optionally a scope and a page) as
  `forbidden` (403), `throttle` (429), `server_error` (5xx), `cut_page` (a body
  cut off halfway) or `timeout` (no answer before the caller's deadline).
  `unreachable` is not an HTTP answer, so the provider's adapter applies it
  at its probe seam (AWS: a region whose EC2 and Lambda endpoints refuse
  connections).
- **The contract.** `conformance.Faulted` checks a faulted sweep against the
  same sweep read clean: the sweep is partial, nothing claims the faulted
  listing complete and nothing covers the rows it lost, so they read as
  unknown, never as deleted. A throttle or a deadline is BudgetOnly; a refusal
  is not, and its note names the permission. `conformance.Claims` checks
  asset-retirement claims recognised by `forget`: each names one type and its
  account and is met by the rows delivered. It does not check provider-finding
  claim counts; the lost GuardDuty payload scenario is checked by D1.
  `conformance.UnitFailed`, `RunNote` and `Retried` check the ADR 117 unit
  contract: a failed unit leaves only its own scopes unread, the run's note
  sums the units' notes, and a retried unit counts once.
- **Expected failures.** `conformance.Expect` reports each check under its id
  (`CK:<provider> <check>`) against `exempt.yaml`, so a violation found today is
  an `expected_fail: new-<slug>` with an expiry, and must keep failing until its
  fix removes the entry.

## Add a provider to the conformance kit

`TestEveryProviderRunsTheConformanceKit` fails for a provider whose collector
the worker registers (`cmd/graph/collect_registry.go`) and whose package runs
no kit, unless `exempt.yaml` lists it as `CK:<provider> kit`. It checks the
provider package, not individual connector configurations. For GCP, the next
provider:

1. **Write the fixture** in `internal/invariants/conformance/gcp.go`: an
   `http.Handler` that answers the collector's calls in the provider's own
   protocol, empty by default, with a few listings scripted across at least
   two pages (Compute instances through `aggregatedList`, IAM service accounts,
   Security Command Center findings). Placeholders only: project `acme-prod`,
   `example.com`.
2. **Write its Protocol**: `Parse` names a request's operation (`compute:
   instances.aggregatedList`), its scope (the project or region) and its page
   (the page token), and `WriteError` renders the provider's own 403, 429 and
   5xx bodies, a 403 naming the permission the way GCP does
   (`compute.instances.list`).
3. **Point the production collector at it** in
   `internal/collect/gcp/conformance_test.go`: the provider's endpoint
   override (an environment variable, or the collector's existing test seam),
   never a second collector. Read one clean sweep first and require it whole.
4. **Run every class on every listing**: for each scripted listing (its
   operation, scope, claim family, types and permission) and each class,
   `conformance.Expect(t, "CK:gcp <class> <family>", conformance.Faulted(clean,
   faulted, target, class))` and `conformance.Claims`. Apply `unreachable` at
   the collector's probe seam. Once GCP implements `collect.ScopedCollector`
   (per project), add the unit checks as `internal/collect/aws` does.
5. **Record what it finds**: a violation is a new bug. Give it an
   `expected_fail: new-<slug>` entry with an expiry in `exempt.yaml` and file
   it; do not loosen the check. Then delete the `CK:gcp kit` exemption.

## Cap discovery and the Cypher sweep

`TestC0_EveryCapIsCatalogued` finds every bound by its shape and requires it in
`caps.yaml` (seeded, so C1 and C2 check it) or in
`internal/invariants/caps_exempt.yaml` with a reason. Run `go test
./internal/invariants -run TestC0 -update` to propose entries for new bounds;
they arrive `proposed: true` until a reviewer confirms them or seeds the bound.

`TestQ_CypherCoverageWarnsOnEveryLabelAndComparison` reads, on every queryable
label, each asset type the load rule can leave out of the graph with `=`,
`CONTAINS`, `STARTS WITH` and `=~`, against an inventory that holds five and a
graph that holds none. Each answer must carry the coverage caveat.
