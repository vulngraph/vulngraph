# Runtime events from Falco and Tetragon

If you already run Falco or Tetragon in a cluster, Vulngraph can show what they report beside the
workload it happened on. You send each sensor's own JSON to one endpoint; Vulngraph attaches every
event to a Kubernetes workload, pod or cluster asset and shows it on the asset's page and to the
investigation chat and MCP clients. Vulngraph does not run a sensor of its own.

Runtime events are context for people and assistants. They never change a risk score, a decision or
a suppression, and they do not start any action. A source test fails the build if the scoring,
enrichment, reasoning or suppression packages import the runtime-events domain; it checks imports,
not what the other packages do with the data they are handed.

## Create the key

An admin creates an API key with the `runtime_events` scope (API keys page, or `POST /api/keys` with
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

Each object is recognised by its shape: a Falco alert (`rule`, `output`, `priority`, `time`) or a
Tetragon event (one of the `process_exec`, `process_kprobe`, `process_tracepoint`,
`process_uprobe`, `process_loader`, `process_lsm` or `process_usdt` keys, with `time` and
`node_name`). Tetragon's `process_exit`, `process_throttle`, `rate_limit_info` and `test` objects are
accepted and not stored: they are counted as `ignored`. Unknown fields are ignored. An object that
matches neither shape makes the whole request a 400 that names the event's position, and so does a
namespace, pod or Tetragon workload name that is not a valid Kubernetes name (lowercase letters,
digits, `-` and `.`, starting and ending with a letter or digit; a namespace is at most 63 bytes, the
others 253). These names build asset ids, so they are refused rather than clipped. Falco's priority is
stored when it is one of Falco's eight levels (`emergency`, `alert`, `critical`, `error`, `warning`,
`notice`, `informational`, `debug`, in any case) and left empty otherwise; Tetragon has none.

For a Tetragon `process_kprobe`, `process_lsm`, `process_tracepoint`, `process_uprobe` or
`process_usdt` event, the stored message says what the probe saw: the probe's name (the function
name, `subsystem:event`, the symbol, or `provider:name`), then its arguments in the order the event
lists them. A socket argument shows `daddr`, `dport`, `protocol` and `family`; a socket address
shows `addr`, `port` and `family`; a file or path argument shows `path`; string and integer
arguments show their value, keyed by the argument's label or its position (`arg0`). For example,
`tcp_connect daddr=203.0.113.9 dport=80 protocol=IPPROTO_TCP family=AF_INET`. If the event has its own
`message`, it comes first, followed by `; ` and the rendering. At most 16 arguments are read, each
value is cut at 128 bytes, an argument of any other kind is left out, and the whole message is
cut at 1024 bytes.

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
`{"log": "..."}`, and Vulngraph answers 400 `matches neither the Falco nor the Tetragon event shape`.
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

## How an event finds its asset

Vulngraph reads the event's namespace and pod and looks for assets by exact id. It never matches by
similar name, and it uses an asset only when the asset at that id is of the expected type, records
this cluster as its region and is live.

1. If the pod is in the inventory and live, and its owner is a Deployment, StatefulSet, DaemonSet or
   Job that is live, the event attaches to that **workload**, which outlives the pod.
2. Otherwise, if the pod is live, it attaches to the **pod**.
3. For Tetragon, when the pod is gone or no longer live but the event names its workload and that
   workload is in the inventory and live, it attaches to the workload. A retained pod that is no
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
  badge), the sensor, when it was last seen, and an activity strip. The strip draws the 7 days as 28
  six-hour cells, oldest first, with a gap between days; a cell is darker the more of its six hours
  kept a sample, and its text alternative reads "Active in N of the last 168 hours". Under the title
  a line says what happened in words: a Tetragon connection probe reads "Connection to
  203.0.113.9:80 (TCP)", a file probe "File access: /etc/shadow", and a Falco rule shows its message
  without the time and priority Falco prepends, and without its trailing field list. A Tetragon event
  kind such as `process_exec` is titled "Process started", with the raw name beside it. Below are the
  command line (the binary followed by its arguments) and chips for the newest sample's pod,
  container, image and node. A card's "Details" button lists every field of the sample and the
  message exactly as the sensor sent it. Rules are ordered by severity (`emergency` first, down to
  `debug`; a rule with no severity comes after every rule that has one), then by last seen, newest
  first, except that rules a person marked expected come last ([below](#marking-a-signal-as-expected)).
  Each card also says how often it was seen ("Seen on 4 of the last 7 days") and has "Ask AI" and,
  for admins, "Mark as expected" buttons. The section shows the first three rules and a "Show all N" button for the rest. It covers
  the last 7 days and lists at most 50 rules; when more exist it says so, and the list is not complete.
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

![The Runtime events section on the asset page of a Kubernetes deployment: five rules from Falco and Tetragon, expanded with Show all and ordered by severity; each card shows a severity accent and badge where present, a seen-before line, a plain-language line, the command, pod, container, image and node chips, last seen and a week-long activity strip](images/runtime-events-dark.png)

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
- **Proposed marks.** A mark written through an API key, or by the MCP `mark_runtime_event_expected`
  tool, is stored as *proposed* and lasts at most 30 days. It is shown as "Suggested as expected by
  an agent" with Confirm, Edit and mark expected, and Dismiss buttons for admins, and it does not
  count as expected until a person confirms it. Confirm keeps the agent's reason and expiry. Edit and
  mark expected opens the mark form filled with the agent's reason and expiry; saving it records the
  admin's own reason and expiry as a confirmed mark set by that admin, and the agent's suggestion is
  replaced. An agent's mark cannot replace a person's mark that has not lapsed.
- **Who decided.** A card shows who is behind a confirmed mark. A mark a person set reads "Expected
  until 14 Jan 2027 — release job opens a shell · set by alice@example.com". A confirmed suggestion
  names both: "· suggested by mcp:agent@example.com, confirmed by alice@example.com".
- **What it changes.** A confirmed, unexpired mark shows an "Expected" chip and the reason on the
  card, and the card sorts after the others under an "Expected (N)" divider, with its severity
  accent kept. The same order applies in the REST response, the investigation and the chat. The
  response carries an `expected` object per rule (`status`, `reason`, `set_by`, `author_kind`,
  `confirmed_by`, `set_at`, `expires_at`, `expired`) and `expectations_known`; when the marks cannot be read, no rule
  carries one and the page says so, which is different from nobody having marked a rule.
- **What it does not change.** Events keep being stored and shown, and a mark never changes a risk
  score, a decision or a suppression. After the expiry the rule is no longer expected: the card
  returns to its place and says "Was marked expected until ...", and a person can mark it again.
- **Audit.** Each set, confirm and clear is an audit row
  ([what is recorded](security-hardening.md#what-is-recorded)).

Each rule's summary also carries `active_days`, the number of distinct UTC days in the last 7 on
which at least one hour kept a sample. The card shows it as "Seen on 4 of the last 7 days · first
seen 6 days ago". It is derived from the sampled hours, so like them it is not a count of events.

## Asking the assistant about a signal

Each card has an "Ask AI" button for any signed-in user. It opens the chat with the question "Explain
this runtime signal and tell me what to do next." and, as the chat's context, the workload's asset id
and name, the rule, the sensor, the severity, when the rule was first and last seen, how many days
and hours it was active, the sample command and whether the rule is marked expected. The sensor's
message is not sent; the sample command is text from inside the workload and the server treats the
context as data.

The assistant is told to call `investigate_resource` for the workload and use what it returns: whether the workload is
internet-facing and by which route, its findings and those on its image's packages, what its pods and their service account
can reach, notes, expected marks and the other runtime signals on the same workload. For a Deployment, StatefulSet,
DaemonSet or Job the investigation has a `workload` section with the internet routes, the pods and the image findings, and
its blast radius is what its pods reach. The answer leads with what the signal is and what the graph adds for this workload,
says how often and when the rule was seen (as samples, not counts) and whether a note or an expected mark explains it, and
recommends one next step. It suggests that a person mark the rule expected, with a reason and expiry, only when a confirmed
note or expected history describes the behaviour and nothing else seen on the workload in the window makes a benign reading
doubtful. When higher-severity signals, an exposed workload with serious findings or a sequence that looks like intrusion
(shell, then download, then credential access, then an outbound connection) is present, it recommends investigating, names
what to check first and says the rule should not be marked expected. It cannot mark a rule expected: the chat has no write
tool, and it is told never to recommend marking a critical, alert or emergency rule expected on recurrence alone. Its answer
comes from a language model and can be wrong.

![Clip: on payments-api, Ask AI on the critical Outbound Connection to C2 Servers rule opens the chat and its answer streams in; it is read from the top: the sequence on the pod, the workload's exposure, its image findings and the cluster role its service account holds, and the advice to investigate now](images/clip-runtime-ai-dark.gif)

![Clip: on checkout, a shell rule an agent suggested as expected; Ask AI opens the chat and the answer cites the note on the workload; then Confirm is clicked and the card moves under the Expected divider](images/clip-runtime-expected-dark.gif)

![The checkout panel after the suggestion was confirmed: the shell rule with an Expected chip under the Expected (1) divider](images/runtime-expected-dark.png)

Both clips were recorded on the local Kubernetes test cluster (kind) described under [examples](examples.md#runtime-events-on-a-workload):
the workloads, exposure, permissions and findings are what the Kubernetes connector collected, and the alerts are sample events
sent through Falcosidekick and Fluent Bit. The assistant's replies are what the model returned in that take; the wait for the
model was shortened and playback is 1.3 times faster than captured. The marked rule's reason and expiry are the agent's suggestion
as an admin confirmed it, so the card still names the agent as who set it.

## Events never affect scoring

No score, reasoning decision, suppression or proposed action reads a runtime event. Using runtime
evidence in scoring is not part of this feature. See [known limitations](known-limitations.md) and
[ADR 099](adr/099-runtime-events-from-existing-sensors.md).
