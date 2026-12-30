# Contributing

Thanks for helping. This page is the human-facing summary of how the project
works; the detailed engineering rules are in [`CLAUDE.md`](CLAUDE.md) (also
available as `AGENTS.md`), which is also read by AI coding assistants. Read
the relevant section there before touching layering, ClickHouse, the graph engine or
the job system.

Vulngraph was developed with AI coding assistants working under those same
rules and the same CI gates (lint, unit, guard-mutation, integration and Helm
jobs in [`.github/workflows/ci.yaml`](.github/workflows/ci.yaml)).
Contributions written with an assistant are welcome on the same terms: you are
responsible for the change, and it is reviewed like any other.

The public git history starts at the first public commit; earlier history is
not published. The ADRs in [`docs/adr/`](docs/adr/README.md) are the record of
why things are the way they are. [Find the decision for your change](docs/adr/README.md#find-the-decision-for-your-change) for scoring, graph publication, remediation or scanning.

The aggregate `CI required` result is the intended required merge check.
See [PR security checks](docs/pr-security-checks.md) for the separate repository
settings needed to enforce it.

## What CI runs, and when

Pull requests run the fast jobs plus integration and invariants when Go, SQL or
OpenAPI files change; the merge queue scopes the heavy release/soak/mutation
checks to changed paths, and every push to `main` runs the full matrix.
`CI required` gates both pull requests and the merge queue.

| Job | Pull request | Merge queue | `main` |
|---|---|---|---|
| classify changed files, golangci-lint, `go test`, generated files, secret scan, frontend, Helm, documentation | yes (change-scoped) | yes (change-scoped) | yes |
| race detector | listed packages touched | every listed package (when Go changes) | every listed package |
| integration + spec contract, invariant suite | when Go, SQL or OpenAPI changes | when Go, SQL or OpenAPI changes | yes |
| structural guards bite | affected rows | affected rows (change-scoped) | every row, 16 shards |
| migration numbering, dependency review | yes | no (compares against PR base) | no |
| govulncheck, release stack, Docker smoke test, pipeline throughput soak | no | change-scoped (throughput: amd64 only) | yes (amd64 + arm64) |

A failure in the merge queue (for example govulncheck, release stack, Docker smoke
or pipeline throughput) drops the pull request from the queue. Run integration tests
locally when changing storage, graph or jobs.

## Before you start

- **Open an issue first** for anything beyond a small fix, describing the
  problem and the shape of the change, so you don't build something the
  project won't take.
- **Larger changes start with an ADR or a spec.** A new feature, connector or
  graph capability, or a change to the data model, API contract or a
  cross-cutting convention, gets a short write-up before the implementation
  PR: an ADR in [`docs/adr/`](docs/adr/README.md) for a durable decision, or a
  spec from [`docs/specs/TEMPLATE.md`](docs/specs/TEMPLATE.md) when the design
  needs working out. Bug fixes, small refactors and dependency bumps don't.
- **Small, focused PRs.** One logical change per PR.

## Engineering standards in brief

The full rules, with the reasons behind them, are in `CLAUDE.md`, whose
"What enforces these rules" section says which are linted, which are tested
and which rest on review. The maintainer reviews outside pull requests; while
there is one maintainer, nobody else reviews the maintainer's own changes
([`GOVERNANCE.md`](GOVERNANCE.md)). The rules reviewers check most often:

- **Layering.** Each domain in `internal/app/<name>/` starts as `domain.go`
  (pure types and sentinel errors), `repo.go` (storage), `service.go`
  (business logic over interfaces it defines) and `handler.go` (transport
  only). golangci-lint blocks storage and driver imports in `domain.go`, in
  handler files, and in `service.go` / `service_*.go`; other files are not
  checked, and some existing ones (for example in `asset/` and `finding/`)
  query storage directly. Put new queries in repo files. If the lint blocks
  you, change the design rather than the lint config.
- **Errors.** Wrap with context (`fmt.Errorf("GetAsset: %w", err)`) wherever
  an error crosses a package or domain boundary. Review checks this, not a
  linter, and older code still has bare `return err` lines. HTTP errors go
  through `pkg/errs` (RFC 9457), never `http.Error`.
- **Unknown is not zero.** Missing data must surface as unknown or as an
  error, never as a clean zero value that reads like a measurement.
- **No autonomous remediation.** Only read-only `observe` actions run without
  a person (ADR 087). Don't add a path that changes cloud state without an
  explicit human approval.
- **API changes** update the matching `openapi/domains/*.yaml` file in the
  same commit; write routes are role-gated in the router (a route test fails
  on an ungated one).
- **Tests land in the same commit** as the code they cover.
- **Hygiene.** No commented-out code, placeholder stubs or speculative
  abstractions (checked in review). Go files stay at or under 800 lines
  (tests and generated code exempt; revive enforces it, and two legacy files
  are grandfathered in `.golangci.yml`). Frontend files have no length limit.

## Prerequisites

- **Platform** -- Linux or macOS, on x86_64 or arm64. On Windows, work inside
  WSL2 and follow the Linux steps. No C toolchain is needed: the binary is pure
  Go (`CGO_ENABLED=0`), graph engine included.
- **Go** -- the version pinned in [`.tool-versions`](.tool-versions)
  (`asdf install` / `mise install` picks it up).
- **bun** -- for the frontend (also pinned in `.tool-versions`).
- **Node.js** -- runs `scripts/*.test.mjs` (also pinned in `.tool-versions`).
- **Docker** (with Compose) -- runs Postgres and ClickHouse locally.
- **golangci-lint** -- version pinned in `.tool-versions`; required, since
  some layering rules (the storage-import bans and SDK quarantines) are
  enforced through it.
- *Optional:* an LLM API key (e.g. `ANTHROPIC_API_KEY`). LLM features are
  optional; the platform works without a key.

## Dev setup

Start the datastores and the rest:

```sh
docker compose up -d                                  # Postgres + ClickHouse
cp .env.example .env                                  # then set GRAPH_SECRET_KEY and GRAPH_RPC_SECRET
set -a; . ./.env; set +a                              # export it (repeat in each new shell)
go run ./cmd/graph migrate
go run ./cmd/graph user create --email you@example.com --role admin  # prints a generated password
cd frontend && bun install && bun run build && cd ..
go run ./cmd/graph serve                              # keeps running
```

and, in a second terminal:

```sh
set -a; . ./.env; set +a
go run ./cmd/graph worker
```

`.env.example` explains how to generate both secrets and turns on the graph
engine (`GRAPH_*`); without those variables the worker opens no graph, serve
has no Cypher, and both log a startup warning saying so. Every variable is
documented in [`docs/configuration.md`](docs/configuration.md).

`docker compose -f deploy/docker-compose/docker-compose.yml up` needs none of
this.

### Frontend development

`bun run build` bakes the UI into the binary, so a UI change otherwise means a
rebuild and a `graph serve` restart. For hot reload, keep `go run ./cmd/graph
serve` running on :8080 and, in another terminal:

```sh
cd frontend && bun install && bun run dev   # http://localhost:5173
```

Vite serves the UI and proxies `/api` to the local server on :8080, so you
sign in with the same account. [`frontend/.env.example`](frontend/.env.example)
covers pointing the proxy at another backend.

## Before opening a PR

Start the PR title with `fix:`, `feat:`, `docs:`, `perf:`, `deps:`, or `chore:`
to identify the change type. The label workflow reads the title (falling back
to the branch prefix) and changed paths to add type, component, and provider
labels, including on fork PRs, on a 15-minute schedule (or a maintainer's manual
run). PRs get `needs-triage` once; a maintainer checks the classification and
removes that label after triage. Labels describe scope,
not approval or passing checks. See the [label guide](.github/LABELS.md).

```sh
go vet ./...
golangci-lint run                     # layering + standards enforced, not advisory
go test ./...
go run ./cmd/graph migrate && go test -tags=integration -p 1 -count=1 ./...  # needs docker compose up
cd frontend && bun run lint && bun run test && bun run build  # typecheck, vitest, bundle
```

The integration tests run one package at a time (`-p 1`), as CI does: they all
share the one compose ClickHouse, and the default cross-package parallelism can
fail unrelated packages with dropped connections.

When you add or change a read surface (an MCP read tool or a REST `GET`), the
invariant suite's static checks ask you to classify its numbers and lists, and
the suite itself runs it against a scripted estate: see
[docs/invariants.md](docs/invariants.md) for running it locally, classifying a
field and adding an invariant.

Some files are generated and committed, and CI fails when one is out of date.
If you touch what a file is derived from, regenerate it and commit the result:

| Generated file | Derived from | Regenerate with |
|---|---|---|
| `frontend/src/generated/graph-schema.json` | `internal/graphschema` registry | `go run ./cmd/graphschema-gen` |
| `frontend/src/generated/score-bands.json` | enrich score-band thresholds | `go run ./cmd/scoreband-gen` |
| `docs/cspm-coverage.md`, `docs/benchmarks.json` | benchmark matrices and framework mappings in `internal/checks` | `go run ./cmd/cspm-coverage` |
| `docs/attack-coverage.md` | MITRE ATT&CK technique tags in `internal/checks` | `go run ./cmd/attack-gen` |
| `internal/checks/required_keys_gen.go` | the checks' `Violates` predicates | `go run ./cmd/checkkeys-gen` |
| `frontend/src/lib/api.gen.ts` | `openapi/` | `cd frontend && bun run gen:api` |

`lefthook.yml` runs `golangci-lint run` and `go test ./...` on pre-commit
(`lefthook install` once, locally); run `go vet`, the integration tests and the
frontend build yourself.

### The website

`website/` is the source of [vulngraph.ai](https://vulngraph.ai/): static HTML and CSS, no build step and no scripts. `index.html` declares a Content-Security-Policy that limits scripts, styles, fonts and fetches to the site
itself (and images to it and the star badge); `check-site.py` checks every top-level `.html` file, requires that exact policy and
rejects inline code, handlers and external hosts as well. The site uses the app's design tokens, copied from
`frontend/src/index.css` into `website/site.css`, and the app's fonts, self-hosted in `website/assets/` with their OFL licences;
keep them in step when the app's palette changes. Change the site in the
same pull request as the feature it describes, and check it with `python3 scripts/check-site.py`. A connector type that the page does not name fails
`TestEveryConnectorTypeIsDocumented`. The `vulngraph.github.io` repository publishes the directory from
`main` on its own schedule. After merging a `website/` change, publish it straight away by running that
repository's Website workflow (`gh workflow run pages.yaml --repo vulngraph/vulngraph.github.io`). The
"Website published" workflow, a daily check, fails if the live site still lags a `website/` change made
more than six hours earlier.

### Cutting a release

Merging to `main` never releases anything. A release is its own step, taken when `main` is in a
state worth shipping:

1. Open a pull request that moves `## [Unreleased]` in `CHANGELOG.md` under `## [X.Y.Z] - <date>`
   and sets `version` and `appVersion` in `deploy/helm-chart/graph/Chart.yaml` to `X.Y.Z` (the
   release refuses a tag that does not match `appVersion`). Merge it.
2. Wait for the CI run on `main` for that merge to go green.
3. Push a signed tag on that commit: `git tag -s vX.Y.Z -m "Vulngraph X.Y.Z" && git push origin vX.Y.Z`.

The "Release image" workflow does not re-run CI: it checks that the tagged commit is on `main` and
has a successful CI run there, then builds, smoke-tests and publishes the image, the CLI binaries
and the GitHub Release. If CI on that commit was superseded by a later merge, tag a commit whose
CI did pass. The same workflow builds the rolling `edge` image nightly, and on demand from
`main` through "Run workflow".

A release shares the account's roughly 20 concurrent runners with every CI run, and GitHub
Actions has no job priority: the "Release image" workflow has no concurrency group or other
setting that moves it ahead of queued CI jobs. Push the tag, or run the workflow by hand,
when the merge queue is idle and no merge-queue or `main` CI run is in progress; the
release's own jobs then start straight away instead of waiting behind a full CI run.

## Performance evidence

For changed workload behavior, identify the affected stable IDs in
[`docs/performance/workloads.json`](docs/performance/workloads.json) and reconcile
registrations/service modules with `go run ./cmd/perf-inventory -check`. The root
unit suite enforces this scope check in required CI. New operations need explicit
membership, ownership, risk and scenarios before they can earn coverage.

A performance fix includes matched baseline/candidate evidence and exact result,
cursor/count, freshness and recovery checks. Gate measured query/read-byte/memory,
API request or cardinality costs when deterministic; deliberately put the old cost
back and verify the guard fails. Shared-runner wall-clock timing is informational.
Record source, fixture, schema/dependencies, hardware/limits and raw artifacts.
Mark affected prior evidence stale when those inputs materially change. Heavy
native, aged and mixed-load scenarios belong in scheduled or release validation;
short PR fixtures never substitute for them. See the
[performance worklist](docs/performance-assurance.md) and
[fixed profiles](docs/performance/README.md).

## Finding something to work on

Look for issues labelled
[`good first issue`](../../issues?q=is%3Aopen+label%3A%22good+first+issue%22)
(small, well-scoped) or
[`help wanted`](../../issues?q=is%3Aopen+label%3A%22help+wanted%22). Comment on
the issue before starting so work isn't duplicated. See
[`.github/LABELS.md`](.github/LABELS.md) for the label set.

## Reporting bugs / requesting features

Open a GitHub issue. Include repro steps for a bug; for a feature, the
problem you're trying to solve (not just the API you imagine).

## Security issues

Do not open a public issue for a security vulnerability — see
[`SECURITY.md`](SECURITY.md).

## Developer Certificate of Origin (DCO)

Sign off each commit under the
[Developer Certificate of Origin](https://developercertificate.org/): by
adding a `Signed-off-by` trailer you certify that you wrote the change, or
otherwise have the right to submit it under this project's Apache-2.0 license. Add
it with `-s`:

```sh
git commit -s -m "asset: fix drift on renamed buckets"
```

which appends `Signed-off-by: Your Name <you@example.com>` using your git
`user.name` and `user.email`. To sign off commits you already made on a
branch, run `git rebase --signoff main`. Maintainers check for the trailer in
review; CI does not check it. There is no CLA.
