# Extending Vulngraph: in-tree extension points

The contracts below live under `internal/`, so Go extensions are built in this
repository. External VM inventory can use the scoped
[package-inventory API](examples.md#bring-your-own-scanner-submit-a-vms-packages).
The retired generic scan-import API is unavailable.

| Extension | Contract | Registered in |
|---|---|---|
| Collector — inventory from a provider | `collect.Collector` | `cmd/graph/collect_registry.go` |
| Check — a posture rule over assets | `checks.Check` | `internal/checks/cis.go` |

Image, IaC and VM inventory analysis use their own jobs and parsers. There is no
embedded external scanner contract. See [ADR 097](adr/097-retire-external-scanning.md).

## `Collector` — inventory Vulngraph *pulls*

```go
type Collector interface {
    Collect(ctx context.Context, cfg map[string]string) (Result, error)
}
```

`cfg` is the connector's decrypted config. `Result` carries `Assets`, `Edges`, and
`Findings` (provider-native findings the provider already computed, such as GuardDuty or
SCC); the sync worker records all three and runs the check registry over the assets.

- **Completeness is explicit.** Set `Result.Partial` when collection was incomplete, and
  call `Result.MarkComplete(scope, types, n)` only for scopes whose enumeration you can prove
  was complete (every page read, no error swallowed). Absence of an asset counts as
  evidence of deletion only under a proven-complete scope, so a transient API error must never look
  like an empty account.
- Wrap errors that retrying cannot fix (bad credentials, missing permissions) with
  `collect.ErrPermanent` so one unreachable connector does not starve the worker pool.
- A new provider also needs a `connector.Type` in `internal/app/connector/domain.go`
  (`Type.Valid` and its `requiredKeys`), then one line in `newCollectRegistry`:

```go
registry.Register(connector.TypeMyProvider, collectmyprovider.New())
```

### Streaming findings

A collector's findings are most of what its sync holds in memory, and `Collect` returns
all of them at once. A collector that can return more findings than the sync worker
records in one chunk (10,000, `findingRecordChunk` in `internal/jobs/sync_findings.go`)
should also implement `collect.FindingStreamer`, so the worker stores each batch and
releases it before the next exists:

```go
type FindingStreamer interface {
    Collector
    CollectStream(ctx context.Context, cfg map[string]string, emit func([]finding.Finding) error) (Result, error)
}
```

- Call `emit` with batches of any size, in any order, from one goroutine at a time.
- A batch belongs to `emit` once passed: do not read, keep or reuse it afterwards. The
  worker zeroes it.
- An error from `emit` stops the collection and is returned. Never swallow it: the
  batches before it are already stored.
- The returned `Result` carries assets, edges, `Partial`, completed enumerations and
  closures exactly as from `Collect`, with `Findings` empty.
- Still implement `Collect`, as `return collect.CollectAll(ctx, c, cfg)`. Callers that do
  not stream (`graph scan`) use it, and both must produce the same findings.

Streamed findings are stored before the collector's error and `Result.Partial` are
known. That changes nothing about completeness: a finding is resolved for its absence
only after a collection that returned no error and proved the listing complete. A
collector whose findings depend on the whole listing (a summary computed over every
finding) holds them anyway and gains nothing from streaming.

`internal/collect/demo` is the reference implementation. No provider collector streams
yet.

Existing collectors under `internal/collect/` (`aws`, `gcp`, `azure`, `oci`, `github`,
`kubernetes`, `okta`, `google`, `cloudflare`, `demo`) are the reference implementations. Keep the provider SDK
behind an unexported interface so the mapping logic is unit-tested without network calls.

Nothing is deleted on that evidence today. The forget service
(`internal/app/forget/domain.go`) only records what it would forget (`FORGET_MODE=shadow`,
the default) or, under `enforce`, writes a tombstone for `security_group` and `vpc`
alone; it removes no rows. A family is evaluated only if it is in that package's audited
allowlist: EC2 instances, security groups, VPCs, addresses and subnets; GCP Compute
instances; Azure VMs; GitHub repositories, workflows, tokens and installations; and
Kubernetes pods. Other families retain inventory until their own enumeration and
scope contracts are covered.

An enforceable scope must select the same population as stored asset metadata.
Kubernetes pod regions are cluster names: a namespace completion cannot stand in
for the entire cluster. The pod claim is emitted only after the namespace listing
and every namespace's pod pages complete. A missing namespace is then covered by
the completed cluster enumeration. A permission failure, expired snapshot or
repeated continuation token cannot produce that claim. Azure VM pages must carry
valid identities; GitHub truncated, malformed or repeated repository pages cannot
authorize deletion. Enrichment failures do not imply the parent resource is absent.

## `Check` — rules Vulngraph *evaluates*

A check is a value, not a type: an ID, metadata, a provider and optional asset type, and a
`Violates func(asset.Asset) bool` predicate. Add it to the `Register(...)` list in
`checks.Default()`.

- `RequiredKeys` and `ProbeValues` are generated, not hand-written: run
  `go run ./cmd/checkkeys-gen` after adding or changing a predicate. They let the lifecycle
  tell "the resource is clean" apart from "the collector did not observe the keys the
  predicate reads", so missing data never closes a finding as fixed.
- Use `SeverityFor`, `TitleFor`, and `EvidenceFor` when one rule covers materially different
  conditions or a responder needs the facts that made it fire.
- The finding id is derived from the check id and asset id, so keep `ID` stable.

Extensions must include tests and follow the layering rules in `CLAUDE.md`.
