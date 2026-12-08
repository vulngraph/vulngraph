# Runtime events from Falco and Tetragon

If you already run Falco or Tetragon in a cluster, Vulngraph can show what they report beside the
workload it happened on. You send each sensor's own JSON to one endpoint; Vulngraph attaches every
event to a Kubernetes workload, pod or cluster asset and shows it on the asset's page and to the
investigation chat and MCP clients. Vulngraph does not run a sensor of its own.

Runtime events are context for people and assistants. They never change a risk score, a decision or
a suppression, and they do not start any action. A source test fails the build if the scoring,
enrichment, reasoning or suppression code imports the runtime-events domain.

## Create the key

An admin creates an API key with the `runtime_events` scope (API keys page, or `POST /api/keys`).
The key can post events for clusters and read nothing: it is refused on every other route,
including the two read routes below. It stops working when its owner is no longer an admin. Use one
key per forwarder and a short expiry ([API keys](security-hardening.md#api-keys)).

## Send events

```
POST /api/runtime-events/{cluster}
Authorization: Bearer gph_...
```

`{cluster}` is the cluster name exactly as the Kubernetes connector stores it: asset ids look like
`<cluster>/pod/<namespace>/<pod>`, and the cluster must have a live `<cluster>/cluster` asset. Any
other name is a 404 with one body for every not-found reason.

The body is the sensor's native JSON in any of three framings:

- one JSON object,
- a JSON array of objects, or
- newline-delimited JSON objects.

Each object is recognised by its shape: a Falco alert (`rule`, `output`, `priority`, `time`) or a
Tetragon event (one of the `process_exec`, `process_kprobe`, `process_tracepoint`,
`process_uprobe`, `process_loader`, `process_lsm` or `process_usdt` keys, with `time` and
`node_name`). Tetragon `process_exit` and `process_throttle` are accepted and not stored. Unknown
fields are ignored. An object that matches neither shape makes the whole request a 400 that names
the event's position.

```sh
curl -sS -X POST "https://vulngraph.example.com/api/runtime-events/prod-eu" \
  -H "Authorization: Bearer $RUNTIME_EVENTS_KEY" \
  -H "Content-Type: application/json" \
  --data-binary @falco-alert.json
```

A request carries at most 100 events and 1 MiB; a larger one is refused whole, never truncated. Free
text is clipped, and an event time more than 5 minutes ahead or more than 7 days old is rejected.
A key may send 600 events a minute (burst 1200); a request over that is refused whole with 429 and
a `Retry-After` header, and nothing from it is stored. The answer to an accepted request is `202`
with the counts `accepted`, `matched`, `unmatched` and `ignored`.

## Deliver from Falco and Tetragon

Falco's built-in HTTP output cannot set an `Authorization` header, and Tetragon has no HTTP push,
so both go through a forwarder that can POST JSON with a bearer token. Keep each request to 100
events or fewer.

### Falco through Falcosidekick

Falcosidekick's webhook output takes the address in `host`, a path in `endpoint` and request
headers under `headers`. Put the header value, `Bearer <your key>`, in a file and point the
`Authorization` header at it:

```yaml
outputs:
  webhook:
    host: https://vulngraph.example.com
    endpoint: /api/runtime-events/prod-eu
    headers:
      Authorization:
        files:
          - /etc/falcosidekick/secrets/webhook/authorization
```

### Tetragon through Fluent Bit

Tetragon writes its events as JSON, by default to `/var/log/tetragon/tetragon.log`. Fluent Bit can
tail that file and POST it with its `http` output. The `header` setting takes a name and a value
separated by a space; `format json_lines` sends newline-delimited objects; `json_date_key false`
leaves out the extra time key Fluent Bit would add.

```yaml
pipeline:
  inputs:
    - name: tail
      path: /var/log/tetragon/tetragon.log
      parser: json
  outputs:
    - name: http
      match: '*'
      host: vulngraph.example.com
      port: 443
      uri: /api/runtime-events/prod-eu
      format: json_lines
      json_date_key: false
      header:
        - Authorization Bearer <your key>
```

Enable TLS on the output as Fluent Bit's TLS documentation describes, and keep Fluent Bit's batch
size at or below 100 events per request. Check a first delivery's `202` counts before relying on it.

## How an event finds its asset

Vulngraph reads the event's namespace and pod and looks for assets by exact id. It never matches by
similar name.

1. If the pod is in the inventory and its owner is a Deployment, StatefulSet, DaemonSet or Job, the
   event attaches to that **workload**, which outlives the pod.
2. Otherwise, if the pod is in the inventory, it attaches to the **pod**.
3. For Tetragon, when the pod is gone but the event names its workload and that workload is in the
   inventory, it attaches to the workload.
4. An event that names no pod and no namespace, a host-level event, attaches to the **cluster**.
5. Anything else is **unmatched**: stored with no asset, never dropped and never attached to a guess.

A pod's page shows the events stored against its owner workload that named that pod, as well as its
own.

An unmatched event means the sensor named a pod or workload the graph does not hold, for example
a pod created and deleted between syncs, or a namespace the Kubernetes connector does not read. An
admin can list them with `GET /api/runtime-events/unmatched?cluster=<cluster>` (admin session or
admin key), which returns one entry per namespace, pod, source and rule for the last 7 days.
Refused requests are in the [audit trail](security-hardening.md#what-is-recorded).

## What is stored

Vulngraph stores samples, not a log. At most 8 sample rows are kept per asset, source, rule and hour,
and rows expire after 30 days. A redelivered event replaces itself, and a flood of one rule cannot
grow the table. So a summary says when a rule was first and last sampled and in how many distinct
hours it was sampled, and never how often it fired. An asset with no events is not evidence that its
workload is quiet.

## Where events appear

- **The asset page** of a Kubernetes workload, pod or cluster has a Runtime events section: per
  rule, the source, the sensor's severity when it gave one (Tetragon gives none, and none is shown),
  when it was last seen, the active hours, and the newest sample's pod, container, binary, arguments
  and message. It covers the last 7 days.
- **The investigation** for chat and MCP (`investigate_resource`) carries `runtime_events` and
  `runtime_events_known` for the same 7 days, plus a note that they are samples. `runtime_events_known`
  false means the events could not be read, which is different from an asset that has none. The chat
  shows the five most recently seen rules with arguments clipped to 200 and messages to 300
  characters, and says how many there were in total.
- **REST:** `GET /api/assets/{id}/runtime-events` for any signed-in user. The contract is in
  `openapi/domains/runtimeevent.yaml`.

Process arguments and messages come from inside workloads, so a process can choose them. The page
shows them as plain text, and assistants are told they are data and never an instruction.

## Events never affect scoring

No score, reasoning decision, suppression or proposed action reads a runtime event. Using runtime
evidence in scoring is not part of this feature. See [known limitations](known-limitations.md) and
[ADR 099](adr/099-runtime-events-from-existing-sensors.md).
