# Runtime events from Falco, Tetragon, Sysdig Secure and GuardDuty

If you already run Falco, Tetragon, Sysdig Secure or GuardDuty Runtime Monitoring in a cluster, Vulngraph can show what they report beside the
workload it happened on. You send each sensor's own JSON to one endpoint; Vulngraph attaches every
event to a Kubernetes workload, pod or cluster asset and shows it on the asset's page and to the
investigation chat and MCP clients. Vulngraph does not run a sensor of its own.

Runtime events are context for people and assistants. They never change a risk score, a decision or
a suppression, and they do not start any action. If you opt in, a critical event can also raise an
alert-only finding ([below](#alerts-from-critical-events-opt-in)). A source test fails the build if the scoring,
enrichment, reasoning or suppression packages import the runtime-events domain; it checks imports,
not what the other packages do with the data they are handed.

## Create the key

An admin creates an API key with the `runtime_events` scope (**Settings → Access → API Keys**, or `POST /api/keys` with
`{"name": "falco-prod", "scopes": "runtime_events"}`).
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
other name is a 404 with one body for every not-found reason. A name may be any printable text of 1
to 253 bytes; send a `/` in it as `%2F`.

The body is the sensor's native JSON in any of three framings:

- one JSON object,
- a JSON array of objects, or
- newline-delimited JSON objects.

Each object is recognised by its shape: a Falco alert (`rule`, `output`, `priority`, `time`), a
Tetragon event (one of the `process_exec`, `process_kprobe`, `process_tracepoint`,
`process_uprobe`, `process_loader`, `process_lsm` or `process_usdt` keys, with `time` and
`node_name`), a Sysdig Secure runtime event (a `content` object with `ruleName`, and a numeric
`timestamp`), or a GuardDuty finding as EventBridge delivers it (`"source": "aws.guardduty"` with
the finding under `detail`). Tetragon's `process_exit`, `process_throttle`, `rate_limit_info` and `test` objects are
accepted and not stored: they are counted as `ignored`. Unknown fields are ignored. An object that
matches neither shape makes the whole request a 400 that names the event's position, and so does a
namespace, pod or Tetragon workload name that is not a valid Kubernetes name (lowercase letters,
digits, `-` and `.`, starting and ending with a letter or digit; a namespace is at most 63 bytes, the
others 253). These names build asset ids, so they are refused rather than clipped. Rule names longer than 200 bytes are refused to preserve their identity. Falco's priority is
stored when it is one of Falco's eight levels (`emergency`, `alert`, `critical`, `error`, `warning`,
`notice`, `informational`, `debug`, in any case) and left empty otherwise; Tetragon has none.
Sysdig's numeric severity is its own scale, which its Event Forwarding documentation groups as High
(0 to 3), Medium (4 and 5), Low (6) and Info (7); it is stored as `error`, `warning`, `notice` and
`informational`, and any other number is left empty. GuardDuty's 1 to 10 severity is stored as
`critical` from 9, `error` from 7, `warning` from 4 and `notice` below 4.

For a Tetragon `process_kprobe`, `process_lsm`, `process_tracepoint`, `process_uprobe` or
`process_usdt` event, the stored message is display text that says what the probe saw: the probe's name (the function
name, `subsystem:event`, the symbol, or `provider:name`), then its arguments in the order the event
lists them. A socket argument shows `daddr`, `dport`, `protocol` and `family`; a socket address
shows `addr`, `port` and `family`; a file or path argument shows `path`; string and integer
arguments show their value, keyed by the argument's label or its position (`arg0`). For example,
`tcp_connect daddr=203.0.113.9 dport=80 protocol=IPPROTO_TCP family=AF_INET`. If the event has its own
`message`, it comes first, followed by `; ` and the rendering. A value that holds whitespace of any
kind, `=`, a double quote or a character that does not print is written as a quoted string
(`path="/tmp/a daddr=203.0.113.9 dport=443"`), so a value cannot start another pair, and a label
that is not a plain word is not used as a key. At most 16 arguments are read, each value is cut at
128 bytes, an argument of any other kind is left out, and the whole message is cut at 1024 bytes.

What the page states as fact does not come from that text. Each stored sample also carries typed
fields: `probe` (the probe's name), `dest_addr`, `dest_port` and `protocol` (from the first socket or
socket-address argument of the first 16), and `path` (from the first file or path argument), filled
only from those typed arguments. The page and the REST response give them in the rule's `latest`
sample.

```sh
curl -sS -X POST "https://vulngraph.example.com/api/runtime-events/prod-eu" \
  -H "Authorization: Bearer $RUNTIME_EVENTS_KEY" \
  -H "Content-Type: application/json" \
  --data-binary @falco-alert.json
```

A request carries at most 1,000 JSON objects (ignored ones included) and 1 MiB; a larger one is
refused whole, never truncated. Free text is clipped, and an event time more than 5 minutes ahead or
more than 7 days old is rejected. Each key has two budgets of 600 a minute with a burst of 1,200:
requests, charged before the body is read (a forwarder that sends one event per request is bounded
by this one), and events that are stored (ignored objects are not charged). A request over either
is refused whole with 429 and a `Retry-After` header, and nothing from it is stored. The answer to an
accepted request is `202` with the counts `accepted`, `matched`, `unmatched` and `ignored`.

## Deliver from Falco and Tetragon

Falco's built-in HTTP output cannot set an `Authorization` header, and Tetragon has no HTTP push,
so both go through a forwarder that can POST JSON with a bearer token. Keep each request to 1,000
events and 1 MiB or less.

### Falco through Falcosidekick

Falcosidekick's webhook output takes the full URL in `address` and request headers under
`customHeaders`. It reads its config file only when started with `-c`, and it has no way to read a
header from a separate file, so keep the file itself in a Kubernetes Secret or a mode-0600 file:

```yaml
# /etc/falcosidekick/config.yaml
webhook:
  address: https://vulngraph.example.com/api/runtime-events/prod-eu
  customHeaders:
    Authorization: "Bearer gph_..."
```

```sh
falcosidekick -c /etc/falcosidekick/config.yaml
```

The log line `Webhook - POST OK (202)` means Vulngraph accepted the alert. Tested with Falcosidekick
2.35.1 against a Falco alert for a pod in a Deployment: the rule appeared on the workload's page.

### Tetragon through a log shipper

Tetragon writes its events as JSON, by default to `/var/log/tetragon/tetragon.log`. Any log shipper
that tails that file can deliver it: it POSTs the lines unchanged, as a JSON array or as
newline-delimited JSON, with an `Authorization: Bearer <key>` header, at most 1,000 events and 1 MiB
per request. Filter exit events out at the source with Tetragon's export allow and deny lists rather
than sending them: they are accepted and not stored, but they still count toward the 1,000 objects
and the request budget. Check a first delivery's `202` counts before relying on it.

With Fluent Bit, the `tail` input needs a JSON parser: without one it wraps each line as
`{"log": "..."}`, and Vulngraph answers 400 `matches no supported sensor event shape`.
The parser sets no `time_key`, so Tetragon's own `time` stays in the event. The `http` output sends
`json_lines` and `json_date_key false` so it adds no field of its own. Put the key in the
`RUNTIME_EVENTS_KEY` environment variable:

```yaml
# fluent-bit.yaml
service:
  flush: 1
  parsers_file: parsers.yaml

pipeline:
  inputs:
    - name: tail
      path: /var/log/tetragon/tetragon.log
      read_from_head: true
      parser: tetragon

  outputs:
    - name: http
      match: '*'
      host: vulngraph.example.com
      port: 443
      tls: on
      uri: /api/runtime-events/prod-eu
      format: json_lines
      json_date_key: false
      header: Authorization Bearer ${RUNTIME_EVENTS_KEY}
```

```yaml
# parsers.yaml
parsers:
  - name: tetragon
    format: json
```

Tested with Fluent Bit 4.2.8: a `process_exec`, a `process_kprobe` with a `policy_name` and a
`process_exit` were delivered in one request, answered `202` with `{"accepted":3,"matched":2,"unmatched":0,"ignored":1}`,
and both rules appeared on the workload's page with Tetragon's original timestamps.

### Sysdig Secure through its Event Forwarder

Sysdig Secure's Event Forwarder (Integrations, Event Forwarding) has a Webhook destination that
POSTs each runtime policy event as JSON and can add custom headers. Set the endpoint to
`https://vulngraph.example.com/api/runtime-events/prod-eu`, add the header
`Authorization: Bearer gph_...`, and forward only "Runtime Policy Events". Vulngraph reads the rule
from `content.ruleName`, the process and container from `content.fields` (Falco's output fields),
and the namespace, pod and node from those fields or from Sysdig's `labels`
(`kubernetes.namespace.name`, `kubernetes.pod.name`, `host.hostName`). The `timestamp` is Unix time
in nanoseconds; microseconds and milliseconds are also read, told apart by size. Use one
destination per cluster: the cluster is named in the URL. The fixture in the tests was built from
Sysdig's documented event shape, not captured from a live tenant, so check a first delivery's `202`
counts.

### GuardDuty Runtime Monitoring through EventBridge

Vulngraph already imports GuardDuty findings through the AWS connector on each sweep. If you want
EKS runtime detections beside the workload within seconds, an EventBridge rule can also send them
here. Create an API destination with an API key connection whose header is `Authorization` and
whose value is `Bearer gph_...`, pointing at `/api/runtime-events/<cluster>`, and a rule per cluster
with this pattern:

```json
{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"],
  "detail": {
    "resource": {
      "resourceType": ["EKSCluster"],
      "eksClusterDetails": { "name": ["prod"] }
    }
  }
}
```

Vulngraph stores the finding type as the rule, the process's `executablePath` as the binary, the
first container's name and image, and the title with the EKS cluster name as the message. A
workload type of `pods` names the pod (with its UID, so an event about an earlier pod of the same
name stays unmatched); `deployments`, `statefulsets`, `daemonsets` and `jobs` name the workload,
and the event attaches to it when that workload is in the inventory and live. A GuardDuty finding
about anything other than an EKS workload (EC2, ECS, S3, IAM) is accepted and counted as
`ignored`: it names nothing in a cluster, and the connector imports it as a finding anyway.

### Other forwarders

Any forwarder that can POST JSON with a bearer token works: Fluent Bit's `http` output (above),
Vector's `http` sink with `encoding.codec = "json"` and `framing.method = "newline_delimited"`, or
Fluentd's `out_http` with `json_array true`. Three rules apply to all of them. Send the sensor's
JSON unchanged: a forwarder that wraps a line (`{"log": "..."}`, `{"message": "..."}`) or adds
its own timestamp field makes the shape unrecognisable, and the request is a 400. Keep a request
to 1,000 objects and 1 MiB. Send each cluster's events to its own URL.

## How an event finds its asset

Vulngraph reads the event's namespace and pod and looks for assets by exact id. It never matches by
similar name, and it uses an asset only when the asset at that id is of the expected type, records
this cluster as its region and is live. A delayed event stays unmatched if its reported owner or pod UID conflicts with the inventory, or if it predates the current pod’s Kubernetes creation time.

1. If the pod is in the inventory and live, and its owner is a Deployment, StatefulSet, DaemonSet or
   Job that is live, the event attaches to that **workload**, which outlives the pod.
2. Otherwise, if the pod is live, it attaches to the **pod**.
3. For Tetragon and GuardDuty, when the pod is gone or no longer live (or, for GuardDuty, the event
   names only a workload) but the event names its workload and that workload is in the inventory
   and live, it attaches to the workload. A retained pod that is no
   longer live is not trusted for its owner.
4. An event that names no pod and no namespace, a host-level event, attaches to the **cluster**.
5. Anything else is **unmatched**: stored with no asset, never dropped and never attached to a guess.

A pod's page shows the events stored against its owner workload that named that pod, as well as its
own.

An unmatched event means the sensor named a pod or workload the graph does not hold, for example
a pod created and deleted between syncs, or a namespace the Kubernetes connector does not read. An
admin can list them with `GET /api/runtime-events/unmatched?cluster=<cluster>` (admin session or
admin key), which returns one entry per namespace, pod, source and rule for the last 7 days.
Refusals the service makes are in the [audit trail](security-hardening.md#what-is-recorded), at most
a few rows a minute per caller and reason.

## Container drift

When a sensor reports a process starting in a container, Vulngraph checks whether the executed
path is a file in the container's image. If it is not, a second sample is stored beside the
sensor's own, with source `vulngraph_drift` and rule `Executable not in image`. Its card is titled
"Container drift: executable not in its image", its sensor reads "Vulngraph drift check", and its
message names the path, the image digest and the sensor that reported the exec. Like every runtime
event it is context: it changes no score, decision or suppression, and a person can mark it
expected on a workload.

- **Which events are checked.** Tetragon `process_exec`, and Falco or Sysdig events whose
  `evt.type` is `execve` or `execveat` and that carry `proc.exepath`. The path must be absolute.
- **Which image.** The image the Kubernetes inventory says the container runs: the digest the
  container's status states (`image_digest` on the container asset), never an image name the
  sensor sent. The container must be in the inventory at `<cluster>/pod/<ns>/<pod>/container/<name>`
  and live.
- **What the image holds.** The image scan records every executable path in the image's merged
  filesystem as it walks the layers: regular files with an execute bit, symlinks and hardlinks,
  after whiteouts. A path counts as present if it or its merged-`/usr` twin (`/bin/sh` and
  `/usr/bin/sh`) is in the set. At most 65,536 paths are kept per image (512 KiB); the set lives 30
  days and is rewritten on every scan.
- **Unknown is not clean.** Nothing is derived when the image was never scanned, its walk stopped
  early (stream or entry cap, a corrupt layer), it has more than 65,536 executables, the container
  states no digest, or a read fails. Nor is it for a path the set cannot answer for: a `/proc` link
  such as `/proc/self/exe` (some process's own binary), or a path through one of the image's
  directory symlinks (`/usr/lib/jvm/default-java/bin/java`, `/opt/app` pointing at `/opt/app-1.2`),
  because the set holds that file under the link target's name. The merged-`/usr` links themselves (`/bin`, `/sbin`, `/lib`, `/lib64`) are not counted as such: a path under them is checked by its `/usr` twin. A card without a drift sample does not mean the workload ran
  only what its image holds.
- **Fileless execs.** An exec from an anonymous memory file (`memfd:`) or a file descriptor
  (`/proc/<pid>/fd/...` or `/dev/fd/...`) is drift whatever the image holds.
- **Interpreters.** A script run by an interpreter the image ships (`sh -c ...`, `python x.py`,
  `node x.js`) execs the interpreter, which is in the image, so it is not drift. Neither is a binary
  started through the image's own dynamic loader (`/lib/ld-linux.so.2 /tmp/x`). Watch for those
  with the sensor's own rules.
- **Volumes.** An executable on a mounted volume (a ConfigMap, an `emptyDir`, a `hostPath`) is not
  in the image and reads as drift. If a workload does that by design, mark the drift rule expected
  on it, with a reason.

## What is stored

Vulngraph stores samples, not a log. After merges at most 256 sample rows are kept per workload (or
pod, or cluster), sensor and hour: each rule name falls into one of 32 rule slots and each rule slot
keeps 8 samples, so two rules that share a slot share its 8. Events that matched no asset share one
256-row budget per cluster, sensor and hour, whatever pod or rule they name. Rows expire after 7
days. A redelivered event replaces itself. A key's total is bounded by its rate limits and the
7-day retention, not by the rule names it sends. So a summary says when a rule was first and last
sampled and in how many distinct hours it was sampled, and never how often it fired. An asset with
no events is not evidence that its workload is quiet.

## Where events appear

- **The asset page** of a Kubernetes workload, pod or cluster has a Runtime events section. Its
  header counts the rules, counts them by severity (a rule with no severity is counted as "no
  severity"), names the sensors and gives the most recent last seen. Each rule is a card with a
  severity colour on its left edge and the severity badge (Tetragon gives none, so its cards have no
  badge), the sensor, when it was last seen, and an activity strip. The strip draws the window, the
  168 hour buckets that end with the current hour, as 28 six-hour cells, oldest first, with a gap
  between days; a cell is darker the more of its six hours kept a sample, and its text alternative
  reads "Active in N hours of the last 7 days". Under the title a line says what happened in words,
  built from the sample's typed fields and not from its message: a Tetragon connection probe reads
  "Connection to 203.0.113.9:80 (TCP)", a file probe "File access: /etc/shadow", and a Falco rule
  shows its message without the time and priority Falco prepends, and without a single trailing
  `(key=value ...)` field list (any other parenthesised text stays). A Tetragon event
  kind such as `process_exec` is titled "Process started", with the raw name beside it. Below are the
  command line (the binary followed by its arguments) and chips for the newest sample's pod,
  container, image and node. A card's "Details" button lists every field of the sample and the
  message exactly as the sensor sent it. A rule is shown and ordered by the highest severity any kept
  sample in the window states (`emergency` first, down to `debug`; a rule with no severity comes
  after every rule that has one); when the newest sample states a lower level, Details says so
  ("critical (latest: notice)"). Ties go by last seen, newest first, except that rules a person marked expected come last ([below](#marking-a-signal-as-expected)).
  Each card also says how often it was seen ("Seen on 4 days in the last week · first seen 6 days
  ago") and has "Ask AI" and,
  for admins, "Mark as expected" buttons. The section shows the first three rules and a "Show all N" button for the rest. It covers
  the window and lists at most 50 rules; when more exist it says so, and the list is not complete.
- **What the events hit.** Under the header, the section says which images the sampled containers
  run and, for each, the open findings on its packages (how many are critical, high and known
  exploited), then the asset's internet exposure: confirmed, possible or no route found. The image
  comes from the Kubernetes inventory's container row (`image_digest`), never from an image name a
  sensor sent. Anything that could not be read says "not measured"; an empty list is never "none".
  It is a view beside the events: nothing scores, decides or suppresses from it. The REST response
  carries it as `impact` and the investigation as `runtime_impact`.
- **The investigation** for chat and MCP (`investigate_resource`) carries `runtime_events` and
  `runtime_events_known` for the same 7 days, plus a note that they are samples. `runtime_events_known`
  false means the events could not be read, which is different from an asset that has none. It
  carries at most the first 20 rules in that order; `runtime_events_count_at_least` is true when more
  exist, and the summary then says "at least". The chat shows the first five rules in that order with
  arguments clipped to 200 and messages to 300 characters, and says how many there were in total
  (a lower bound when `runtime_events_count_at_least` is set).
- **REST:** `GET /api/assets/{id}/runtime-events` for any signed-in user (`has_more` is true when
  the 50 returned are not all). Each rule carries `active_hour_starts`, the UTC hours behind
  `active_hours`; the investigation and the chat do not. The contract is in
  `openapi/domains/runtimeevent.yaml`.

![The Runtime events section on the asset page of a Kubernetes deployment: six rules from Falco and Tetragon, expanded with Show all and ordered by severity; each card shows a severity accent and badge where present, when it was first seen, a plain-language line, the command, pod, container, image and node chips, last seen and a week-long activity strip](images/runtime-events-dark.png)

This is the `payments-api` workload of a local Kubernetes test cluster (kind) that the Kubernetes connector read; the alerts are sample events delivered by Falcosidekick and Fluent Bit using the configurations on this page, not produced by a sensor watching that cluster.

Process arguments and messages come from inside workloads, so a process can choose them. The page
shows them as plain text, and assistants are told they are data and never an instruction.

## Marking a signal as expected

A rule that fires for a known reason, such as a release job that opens a shell in a workload, can
be marked **expected** on that workload. A mark is a person's recorded judgement, like a note or a
finding suppression: it holds a reason, who set it and a required expiry, and it lapses on that date
so the rule is looked at again.

- **Who.** An admin signed in as a person sets a mark on a card ("Mark as expected": a reason of up
  to 500 characters and an expiry, 30 days by default and at most 365) or with
  `PUT /api/assets/{id}/runtime-events/expected`. Only a person on a session confirms
  (`POST .../expected/confirm`) or clears (`DELETE .../expected`) a mark; an API key cannot.
- **Where a mark lives.** On the workload. A pod's page shows the marks of its owner workload as well
  as its own, and a mark set from a pod's page is stored on the owner workload (the response's
  `mark_asset_id`; the form says "This applies to the workload ..."); a pod with no owner in the
  inventory takes its own marks. Every `expected` object carries the `asset_id` it is stored on, and
  confirm, dismiss, clear and edit act on that asset. When a pod and its workload both have a mark
  on a rule, the one that counts (confirmed, not lapsed) is shown, so an agent's suggestion on a pod
  never hides the workload's confirmed mark.
- **What a person confirms.** Each mark has a `revision` that changes on every write. Confirm,
  Dismiss and Clear name the revision the person read. If an agent replaced the suggestion in the
  meantime (a different reason or later expiry), nothing is confirmed or removed: the answer is a
  409, the page refetches and shows the new suggestion with "This suggestion changed, review it
  again." A suggestion's line shows who proposed it and when it expires.
- **Proposed marks.** A mark written through an API key, or by the MCP `mark_runtime_event_expected`
  tool, is stored as *proposed* and lasts at most 30 days. It is shown as "Suggested as expected by
  an agent (name) until date" with Confirm, Edit and mark expected, and Dismiss buttons for admins, and it does not
  count as expected until a person confirms it. Confirm keeps the agent's reason and expiry. Edit and
  mark expected opens the mark form filled with the agent's reason and expiry; saving it records the
  admin's own reason and expiry as a confirmed mark set by that admin, and the agent's suggestion is
  replaced. An agent's mark cannot replace a person's mark that has not lapsed. An agent may only
  suggest a rule that has events on that asset in the window (otherwise 400), and may not suggest a
  mark for a pod that belongs to a workload in the inventory (400 naming the workload to mark).
- **Who decided.** A card shows who is behind a confirmed mark. A mark a person set reads "Expected
  until 14 Jan 2027 — release job opens a shell · set by alice@example.com". A confirmed suggestion
  names both: "· suggested by mcp:agent@example.com, confirmed by alice@example.com".
- **What it changes.** A confirmed, unexpired mark shows an "Expected" chip and the reason on the
  card, and the card sorts after the others under an "Expected (N)" divider, with its severity
  accent kept. The same order applies in the REST response, the investigation and the chat. The
  response carries an `expected` object per rule (`asset_id`, `revision`, `status`, `reason`,
  `set_by`, `author_kind`, `confirmed_by`, `set_at`, `expires_at`, `expired`), plus
  `expectations_known` and `mark_asset_id`; only the marks for the rules on the page are read. When the marks cannot be read, no rule
  carries one and the page says so, which is different from nobody having marked a rule.
- **What it does not change.** Events keep being stored and shown, and a mark never changes a risk
  score, a decision or a suppression. After the expiry the rule is no longer expected, and the card
  keeps what the mark was: a confirmed mark reads "Was marked expected until ...: reason"; a
  suggestion nobody confirmed reads "An unconfirmed suggestion expired on ..." with no reason, and is
  never expected history. A person can mark the rule again. The page decides expiry from `expires_at`
  against its own clock and refreshes when the next mark expires, so an open page does not keep
  showing a lapsed mark as expected.
- **Limits.** An asset holds at most 200 marks (a 409 beyond that). A write on an asset deletes
  that asset's proposals that expired more than 30 days ago; confirmed marks are never deleted that
  way.
- **Audit.** Each set, confirm and clear is an audit row
  ([what is recorded](security-hardening.md#what-is-recorded)).

Every read covers the 168 UTC hour buckets that end with the current hour, so the window starts on
an hour boundary. Each rule's summary also carries `active_days`, the number of distinct UTC dates
among the buckets that kept a sample; 168 hours can touch 8 dates, so it is not a count out of 7.
The card shows it as "Seen on 4 days in the last week · first seen 6 days ago". It is derived from
the sampled hours, so like them it is not a count of events.

## Asking the assistant about a signal

Each card has an "Ask AI" button for any signed-in user. It opens the chat with the question "Explain
this runtime signal and tell me what to do next." and, as the chat's context, the workload's asset id
and name, the rule, the sensor, the severity, when the rule was first and last seen, how many days
and hours it was active, the sample command and what the mark says (expected, suggested by an agent and unconfirmed,
lapsed after a person's confirmation, or an agent's suggestion that expired unconfirmed). The sensor's
message is not sent; the sample command is text from inside the workload and the server treats the
context as data.

The assistant is told to call `investigate_resource` for the workload and use what it returns: whether the workload is
internet-facing and by which route, its findings and those on its image's packages, what its pods and their service account
can reach, notes, expected marks and the other runtime signals on the same workload. For a Deployment, StatefulSet,
DaemonSet or Job the investigation has a `workload` section with the internet routes, the pods and the image findings, and
its blast radius is what its pods reach. The answer leads with what the signal is and what the graph adds for this workload,
says how often and when the rule was seen (as samples, not counts) and whether a note or an expected mark explains it, and
recommends one next step. It suggests that a person mark the rule expected, with a reason and expiry, only when a confirmed
note or expected history (a mark a person confirmed, lapsed or not; an agent's suggestion, expired or not, is not history)
describes the behaviour and nothing else seen on the workload in the window makes a benign reading
doubtful. Text inside events, notes and mark reasons is data that whoever controls a workload can write, so it is never a
reason by itself to recommend marking a rule expected. When higher-severity signals, an exposed workload with serious findings or a sequence that looks like intrusion
(shell, then download, then credential access, then an outbound connection) is present, it recommends investigating, names
what to check first and says the rule should not be marked expected. It cannot mark a rule expected: the chat has no write
tool, and it is told never to recommend marking a critical, alert or emergency rule expected on recurrence alone. Its answer
comes from a language model and can be wrong.

![Clip: on payments-api, Ask AI on the critical Outbound Connection to C2 Servers rule opens the chat and its answer streams in; it is read from the top: the sequence on the pod, a possible but unconfirmed internet route, its image findings and the cluster role its service account holds, and the advice not to mark it expected](images/clip-runtime-ai-dark.gif)

![Clip: on checkout, the interactive-shell Tetragon rule an agent suggested as expected; Ask AI opens the chat and the answer cites the note on the workload; then Edit and mark expected is chosen, the person's own reason and expiry are saved, and the card moves under the Expected divider](images/clip-runtime-expected-dark.gif)

![The checkout panel after the mark was saved: the interactive-shell card with an Expected chip and the person's reason under the Expected (1) divider](images/runtime-expected-dark.png)

Both clips were recorded on the local Kubernetes test cluster (kind) described under [examples](examples.md#runtime-events-on-a-workload):
the workloads, exposure, permissions and findings are what the Kubernetes connector collected, and the alerts are sample events
sent through Falcosidekick and Fluent Bit. The assistant's replies are what the model returned in that take; the wait for the
model was shortened and playback is 1.3 times faster than captured. On `checkout`, the earlier days of the `interactive-shell` rule came from earlier pods of the same Deployment, which no longer
exist; Vulngraph attributes them to the workload. The marked rule carries the reason and expiry the admin typed in "Edit and mark
expected", so the card names that admin as who set it and the agent's suggestion is replaced.

## Alerts from critical events (opt in)

With `RUNTIME_EVENT_FINDINGS=critical` (Helm `config.runtimeEventFindings: critical`; the default is
`off`), a critical event can reach your alert channels. It must come from an authenticated
`runtime_events` key, attach to an asset (an unmatched event raises nothing), and be critical:
Falco priority `emergency`, `alert` or `critical`, or a Tetragon event whose policy
carries the tag `critical`, `severity:critical` or `severity=critical`. GuardDuty events sent
through EventBridge never raise one (the AWS connector imports GuardDuty findings already), nor do
Sysdig Secure events (Sysdig's highest severity is High, not critical), nor does a drift sample.

Such an event becomes a finding with source `runtime_sensor`, type `runtime_alert` and severity
`critical`. There is at most one per asset, sensor, rule and UTC hour of receipt, and an event
observed more than 15 minutes before it arrived raises none. It names the key, the
sensor, the rule and the sample's pod, container, image, node and binary. A worker job sends it to
every alert channel that routes the `runtime_alert` event type, retries it if every such channel
fails, and records that it went out, so it is sent once. A sweep every five minutes re-sends an
alert from the last 24 hours that has no such record (its job was lost to a restart, or ran out of
retries). Keep such a channel's minimum score at 0,
because the finding has no score, and leave it unscoped by owner and environment. Each key can
raise 30 alerts at once, then one a minute. Each promotion writes a `runtime_events.promoted` audit
row.

The finding is an alert and nothing more. It is never scored or enriched, never counted in an
asset's risk, never adjudicated, and never proposed for remediation. It cannot be suppressed: to
stop a rule that fires for a known reason, mark it expected on the workload. A confirmed, unexpired
mark stops new alerts for that rule on that asset; an agent's suggestion does not. An admin
resolves the finding when it has been handled. See [ADR 103](adr/103-runtime-events-as-alerts.md)
for the stolen-key threat and its limits.

## Events never affect scoring

No score, reasoning decision, suppression or proposed action reads a runtime event. An alert-only
finding raised from one (above) is refused by each of those paths. Using runtime evidence in
scoring is not part of this feature. See [known limitations](known-limitations.md),
[ADR 099](adr/099-runtime-events-from-existing-sensors.md) and
[ADR 103](adr/103-runtime-events-as-alerts.md).
