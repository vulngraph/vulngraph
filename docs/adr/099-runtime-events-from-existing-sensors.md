# ADR 099 — Runtime events from sensors customers already run

**Status:** accepted

## Context

Many customers already run Falco or Tetragon in their clusters. Vulngraph will
not ship a sensor of its own: a second agent per node is operational weight
this project does not carry. What it can do is accept what those sensors already
produce, attach each event to the Kubernetes workload it is about, and show it
beside that workload as context. A later step presents the events to people and
assistants; this ADR covers ingest and storage only.

## Decision

**Events are context, never evidence.** Nothing that scores, decides or
suppresses may read them. The trust guard in `internal/app/note` forbids those
packages from importing `internal/app/runtimeevent`, the same rule that keeps
notes out of scoring (an import cannot be added by accident, so a new reader is
a reviewed decision). Using runtime evidence in scoring remains a separate
future decision with its own ADR.

**A restricted API key scope, `runtime_events`, not request signing.** Neither
sensor can sign a request, and Falco's own HTTP output cannot send an
Authorization header, so delivery goes through a forwarder that can set one.
The scope follows the `inventory` scope: only an admin may mint it, the key
reads as viewer elsewhere, and `RequireAuth` refuses it on every route except
`POST /api/runtime-events/{cluster}` (not `/api/mcp`, not any read). The handler
then requires the scope itself, so a session, an ordinary key and an `inventory`
key are all refused with 403, and a key whose owner is no longer an admin stops
working. The restricted-scope allowlist is now a map from scope to routes, with
`inventory` unchanged.

**The cluster is named in the URL**, exactly as the Kubernetes connector stores
it (asset ids are `<cluster>/...`). A sensor knows the node, pod and namespace
but not the name Vulngraph gave the cluster, and putting it in the path keeps
the body the sensor's own. A cluster with no live `<cluster>/cluster` asset is a
404 with one body for every not-found reason.

**Native formats are accepted.** The body is one JSON object, an array, or
newline-delimited objects, and each object's format is detected by shape (Falco
alert, or Tetragon event with one process event key). No customer-side
transformation is needed. Decoding is lenient about unknown fields, because
sensor formats evolve, and strict about shape: an object matching neither makes
the whole request a 400 naming its index. Tetragon `process_exit` (and the
sensor's own throttle notice) is accepted and not stored: it adds volume and no
signal. Limits: 1 MiB, 100 events a request, over either is refused, never
truncated.

**Exact-id mapping; unmatched events stay visible.** An event with a pod is
read by exact asset id (`<cluster>/pod/<ns>/<pod>`). If that pod's metadata
names a Deployment, StatefulSet, DaemonSet or Job owner, the target is the owner
workload, which outlives the pod; otherwise the pod. For Tetragon, a pod that is
gone but whose event names its workload attaches to that workload only if the
asset exists. A host-level event attaches to the cluster. Nothing is matched by
similar name, and an event that finds no asset is stored as unmatched (empty
asset id) rather than dropped or attached to a guess.

**A bounded sample, not a log.** The `runtime_events` table is a
ReplacingMergeTree whose sorting key ends in `(bucket_hour, slot)`, where
`slot` is a stable hash of the event's identifying fields modulo 8. At most 8
sample rows are kept per (asset, cluster, source, rule, hour); a redelivered
event lands in the same slot and replaces itself; a flood of one rule on one
workload replaces samples and cannot grow the table. Rows expire after 30 days.
The write is one batched insert per request. Per key, a token bucket charged per
event (600 a minute, burst 1200) refuses an over-budget request whole with 429
and `Retry-After`, because forwarders retry.

**Audit refusals, not volume.** Each refused request (wrong scope, unknown
cluster, rate limited, malformed) is audited; accepted requests are not, and
produce one log line with their counts.

## Consequences and limits

- The store holds samples, not counts. Summaries say how many distinct hours a
  rule was active and when it was first and last sampled, not how often it fired.
- Host-level events attach to the cluster, not to a node: Vulngraph has no node
  asset for them to attach to.
- A pod that is gone from the inventory before its event arrives is unmatched
  unless the sensor names its workload (Tetragon). Unmatched events of one rule
  share one sample budget per cluster and hour, whatever pod they name.
- Falco's HTTP output does not retry, so a 429 or a failed delivery loses those
  events unless a forwarder sits in between.
- A stolen key can plant misleading context for the clusters of its deployment,
  and it can read nothing. That is why the data is context only.
