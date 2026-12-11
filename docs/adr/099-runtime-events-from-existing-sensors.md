# ADR 099 — Runtime events from sensors customers already run

**Status:** accepted · superseded in part by [ADR 103](103-runtime-events-as-alerts.md): with
`RUNTIME_EVENT_FINDINGS=critical`, a critical event can raise an alert-only finding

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
notes out of scoring. The guard checks imports only: it does not see data
handed to a package by a caller, so a new reader is a reviewed decision. Using runtime evidence in scoring remains a separate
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
sensor's own notices: `process_throttle`, `rate_limit_info`, `test`) is accepted
and not stored: it adds volume and no signal. Limits: 1 MiB and 1,000 JSON
objects a request, ignored ones included; over either is refused, never
truncated. Arrays and streams decode through a token decoder that stops at the
limit. Namespace, pod and Tetragon workload names build asset ids, so they must
be Kubernetes names (RFC 1123, namespace at most 63 bytes) or the request is a
400; they are never clipped. Falco's priority is stored when it is one of
Falco's eight levels and left empty otherwise.

**Exact-id mapping; unmatched events stay visible.** An event with a pod is
read by exact asset id (`<cluster>/pod/<ns>/<pod>`), and the asset found there
is used only if it is of the expected type, records the request's cluster as
its region and is live: ids are built from request text and, because cluster
names may contain `/`, can spell another cluster's assets. If a live pod's
metadata names a Deployment, StatefulSet, DaemonSet or Job owner that is live,
the target is the owner workload, which outlives the pod; otherwise the pod. A
pod that is gone or not live is not trusted for its owner; for Tetragon, an
event that names its workload attaches to that workload only if the asset
exists, is of that type, belongs to the cluster and is live. Any printable
cluster name of 1 to 253 bytes is accepted (a `/` is sent as `%2F`); whether a
cluster exists is the asset check's to decide. A host-level event attaches to the cluster. Nothing is matched by
similar name, and an event that finds no asset is stored as unmatched (empty
asset id) rather than dropped or attached to a guess.

**A bounded sample, not a log.** The `runtime_events` table is a
ReplacingMergeTree with sorting key
`(asset_id, cluster, source, bucket_hour, rule_slot, slot)`. `rule_slot` is a
stable hash of the rule name modulo 32 and `slot` a stable hash of the event's
identifying fields modulo 8. The rule name is a plain column, not a key column,
because it is sender-supplied text: after merges at most 32 x 8 = 256 sample
rows remain per (asset, cluster, source, hour) whatever rule names are sent, and
two rules that share a rule slot share its 8 slots. Events that matched no asset
share one such budget per (cluster, source, hour). A redelivered event lands in
the same slots and replaces itself. Rows expire after 7 days, which is also how
far the readers look back (`runtimeevent.Retention`). A key's total is bounded
by its rate limits and the retention. Reads select the page's (source, rule)
keys first and hydrate only those, one past the page of 50 so that a capped
list is reported as a lower bound (`has_more`). The write is one batched insert
per request. Per key there are two token buckets, each 600 a minute with a burst
of 1200: requests, charged before the body is read, and stored events (ignored
objects are not charged). A request over either is refused whole with 429 and
`Retry-After`, because forwarders retry.

**Audit refusals, not volume.** A refusal the runtime-events service makes
(forbidden, unknown cluster, rate limited, malformed, too large, store failure)
is audited as `runtime_events.refused`, at most three rows and then one a minute
per caller and reason; a refusal over that budget is a warning log line with its
reason, so a flood of bad requests cannot grow the seven-year audit table.
Accepted requests are not audited and produce one log line with their counts.
Refusals before the service follow those middlewares' own behaviour and are not
audited by it: `RequireAuth` refuses a key of another restricted scope with a
warning log line and no audit row, `RequireRole` refuses a role below viewer
with a plain 403, and the body-limit middleware answers a declared-oversize body
with 413 before the handler runs.

## Consequences and limits

- The store holds samples, not counts. Summaries say how many distinct hours a
  rule was active and when it was first and last sampled, not how often it fired.
- Host-level events attach to the cluster, not to a node: Vulngraph has no node
  asset for them to attach to.
- A pod that is gone from the inventory before its event arrives is unmatched
  unless the sensor names its workload (Tetragon). Unmatched events of one
  cluster, sensor and hour share one 256-row budget, whatever pod or rule they
  name.
- Reads list at most 50 rules; a longer list is flagged, and an investigation
  carries the 20 most recently seen rules, so a count shown with the flag is "at
  least".
- Falco's HTTP output does not retry, so a 429 or a failed delivery loses those
  events unless a forwarder sits in between.
- A stolen key can plant misleading context for the clusters of its deployment,
  and it can read nothing. That is why the data is context only.

## Amendment (2026-12-08) — a person can mark a rule expected

People asked whether a rule on a workload is known and fine. Events stay context, so the answer is
also context: an **expected mark** on one (workload, sensor, rule), with a reason, who set it and a
required expiry, kept in Postgres beside notes and suppressions.

- A mark records a human judgement. It never deletes or hides an event, never changes a score or a
  decision, and the scoring packages still may not import the domain. It lapses, and a lapsed mark
  is shown as history, not as expected.
- It follows the notes and suppression rules: a person sets it as a confirmed mark for at most 365
  days; an API key or the MCP tool stores it proposed for at most 30 days, shown as a suggestion until
  a person on a session confirms it; confirm and clear are session-only; an agent cannot replace a
  person's live mark; set, confirm and clear are audited.
- The reader joins the marks onto the rule summaries after the ClickHouse read, so the page, the REST
  response, the investigation and the chat agree, and puts confirmed unexpired rules last. A failed
  read of the marks is `expectations_known=false`, never "not expected".
- The chat has no write tool. Its prompt says only a person can mark a rule expected and not to
  recommend it for a critical, alert or emergency rule on recurrence alone.
- Hardening after review: each mark has a `revision` that every write replaces, and a person's
  confirm, dismiss or clear names the revision they read (409 if it changed), so a click cannot
  confirm a proposal that replaced the one on screen. A mark carries its own `asset_id`; marks live
  on the workload, a pod's page writes new marks to its owner, and a mark that counts wins over one
  that does not. An agent may only suggest a rule observed on the asset and not for an owned pod; an
  asset holds at most 200 marks and its proposals expired over 30 days are deleted on write
  (confirmed marks are not). A lapsed mark keeps whether a person had confirmed it, and only a
  person's confirmed mark counts as expected history for the assistant.
- Sample facts are typed: a probe's destination, protocol, path and name are stored from typed
  arguments only and the message is display text with quoted values, so text inside a workload
  cannot forge a connection or a path. A rule's severity is the highest in the window, with the
  latest named when it differs, and the read window is 168 whole hour buckets.
