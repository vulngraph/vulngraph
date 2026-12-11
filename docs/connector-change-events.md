# Refresh inventory after a provider change

An enabled inventory connector can accept a signed hint that its source changed.
Vulngraph queues a full sync of that connector using its stored read credentials.
The sender cannot write findings, choose a role or supply inventory. The periodic
sync remains the backstop for lost notifications and failed collection.

## Connect a sender

1. Set a random `change_event_secret` in the connector config. The Add connector
   form masks the optional field. Give each connector a distinct secret.
   A connector's config cannot be edited after it is created, so the secret
   has to be set then and cannot be rotated on an existing connector.
2. Run the sender in the environment that already receives authenticated provider
   events. Set `VG_ORIGIN` to the HTTPS origin of Vulngraph, `VG_CONNECTOR_ID`
   to the connector UUID and `VG_CHANGE_SECRET` from your secret manager. Keep
   these settings outside event payloads. Scope the source to the same account,
   project, subscription, tenant or cluster as the connector.
3. For an existing automation, run `python3 deploy/change-events/relay.py EVENT_ID`
   when a relevant change arrives. The sender signs a fresh request each attempt.
   Only acknowledge the source after the command exits successfully. Use durable
   retries with backoff and a dead-letter destination; alert on undelivered
   messages and on the connector's last successful sync.
4. Trigger an in-scope change, verify the connector completed a sync and check
   the affected asset or finding. Repeat after remediation. A 202 covers queue
   acceptance; collection, correlation and graph publication happen later.

## GCP

Configure a project-scoped Cloud Asset Inventory feed to publish to a dedicated
Pub/Sub topic. For firewall changes, select `compute.googleapis.com/Firewall`
and resource content. Allow the feed service agent to publish. Deploy the Python
Cloud Run function from `deploy/change-events` with entry point
`inventory_changed`, a Pub/Sub trigger for that topic, authenticated invocation
and retries enabled. Set `VG_PUBSUB_SOURCE` to
`//pubsub.googleapis.com/projects/PROJECT/topics/TOPIC` in addition to the three
sender settings. Restrict publish permissions on the topic: every message on it
can request a refresh. The existing GCP collector reads current project state.

[Cloud Asset Inventory feeds](https://cloud.google.com/asset-inventory/docs/monitoring-asset-changes)

## Azure

Create an Event Grid subscription at the monitored subscription or resource
group. Route successful resource write, delete and action events to a dedicated
Service Bus queue using **Event Grid schema**. Filter the subject to network
security groups for an NSG-only trigger. Grant Event Grid permission to send to
the queue. Deploy the Python Functions app from `deploy/change-events`; set
`VG_QUEUE_NAME`, `ServiceBusConnection` (or its identity-based settings) and
`VG_AZURE_TOPIC` to the exact expected Event Grid topic resource ID. Grant the
function receive permission. The trigger completes a message on success and
lets the queue retry on failure. Size the retry/dead-letter policy for the
longest expected sync.

[Azure resource events](https://learn.microsoft.com/en-us/azure/event-grid/event-schema-resource-groups)

## Oracle Cloud Infrastructure

Create an OCI Events rule in the connector's region and compartment. Select bucket create, update and delete. For connectors collecting Compute and OKE, also select instance launch, action and terminate end events, instance updates, and cluster create, update and delete end events.
Route it to an Oracle Function with invoke permission scoped to Events.
In a Python Fn FDK application, copy `oci_function.py` and `relay.py` alongside
the generated handler and export `from oci_function import handler` in
`func.py`. Set `VG_OCI_COMPARTMENT` and the three sender settings above.
The function verifies the compartment and event type before forwarding the
event ID. Sync rereads the configured inventory with the connector credentials.
Keep periodic reconciliation enabled for missed delivery and retention.

[Oracle event types and example envelopes](https://docs.oracle.com/en-us/iaas/Content/Events/Reference/eventsproducers.htm)

## AWS and GitHub

For an AWS account, deploy `aws_lambda.handler` with `relay.py` in the same Lambda
package. Set `VG_AWS_ACCOUNT` and `VG_AWS_REGION`. Grant invoke permission only
to the selected EventBridge rule and restrict it to relevant management writes.
Enable retries and a failure destination on the function's asynchronous invocation.
This sender requests a full AWS sync. The targeted EC2 rule consumer has its
own configuration. If a matching rule refresh is queued, its future EC2 read covers the
notification and the consumer acknowledges the SQS message. If the matching job is already
running, the message stays in SQS for redelivery.

For GitHub, use the [connector's native webhook](connecting.md#github).
Trusted automation can also invoke the command-line sender.

## Kubernetes, Okta, Workspace and Cloudflare

Deploy the Python HTTP function `provider_change` from `deploy/change-events`
on an HTTPS endpoint reachable by the provider. Run one instance per connector.
Set `VG_HTTP_SOURCE` to the mode below and set a random `VG_SOURCE_TOKEN` that
is distinct from the secret used to sign outbound Vulngraph requests. Each
function's destination is fixed by its deployment configuration. The relay
forwards only a delivery ID. Its inbound body limit is 5 MiB per batch.

| Mode | Configure at the source |
|---|---|
| `kubernetes` | On a cluster where you control the API server's audit backend, configure an audit webhook kubeconfig with the relay URL, a trusted CA and the source token as its bearer token. Use an audit policy at Metadata level scoped to relevant workload/network resources, write verbs and completed responses. A batch of successful mutations requests one cluster refresh. On managed clusters that only export audit logs, invoke the CLI from your existing log consumer instead. |
| `okta` | Create an event hook for relevant user, group and policy lifecycle changes. Configure its Authorization header as `Bearer <VG_SOURCE_TOKEN>`. Verify the endpoint in Okta. The authenticated verification GET echoes the challenge. One POST batch requests a refresh. Okta has a three-second timeout and at most one retry, so retain periodic sync or buffer events through a durable consumer when bounded retries are insufficient. |
| `workspace` | Create a Reports API activities watch for relevant admin activity. Use the function URL as the address and the source token as the channel token. Set `VG_CHANNEL_ID` to the watch channel ID. The setup sync notification is acknowledged without a refresh. Set `VG_RESOURCE_ID` from the watch response before relying on activity deliveries. Renew the channel before expiration and provision the replacement channel's relay settings. |
| `cloudflare` | With the DNS connector installed and access to a suitable audit Logpush dataset, use an HTTPS Logpush destination with a custom Authorization header of `Bearer <VG_SOURCE_TOKEN>`. Restrict the source job to DNS configuration changes for this connector's zone. Keep compressed batches below the relay limit. Each authenticated gzip batch, including a destination-validation upload, may request one DNS sync. Do not send request traffic logs. |

The HTTP relays surface downstream failures to the provider. Actual retry limits
and timeouts depend on the source. Providers without durable redelivery rely on
the periodic sync to repair gaps. AWS organization discovery and the demo
connector do not accept hints.

[Kubernetes auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
· [Okta event hooks](https://developer.okta.com/docs/concepts/event-hooks/)
· [Workspace watch channels](https://developers.google.com/workspace/admin/reports/v1/guides/push)
· [Cloudflare HTTP Logpush](https://developers.cloudflare.com/logs/logpush/logpush-job/enable-destinations/http/)

## Wire contract

POST JSON to `/api/webhooks/connectors/{id}` with string fields
`connector_id` and `delivery_id`. The ID in the signed body must match the path.
Sign the exact bytes with `X-Graph-Timestamp` (Unix seconds) and
`X-Graph-Signature: sha256=HEX_HMAC_SHA256(secret, timestamp + "." + body)`.
The receiver allows five minutes of clock skew. Use TLS and keep clocks in sync.

A queued sync can cover multiple deliveries. If an existing sync is already
running, the receiver returns 503 with `Retry-After: 15` because that sync
might already have read the changed resource. Retry a 503 with a fresh
signature. A sync of a large account can run for several minutes, so a sender
whose retries end sooner loses that notification, and the change is picked up
by the next periodic sync instead. Put a durable queue with a long retry
window in front of such a sender. Invalid signatures, disabled connectors and connectors without a
secret return 401. Fix the sender configuration on persistent 4xx responses.

Each accepted delivery asks for a full connector sync, so the receiver keeps a
floor of five minutes after the connector's last sync attempt. A delivery that
arrives sooner is accepted and its sync is scheduled for the end of that
window. Later deliveries join the scheduled sync. While one is scheduled,
**Sync now** and the periodic sweep join it as well, so they also wait for the
window to end.

Delivery is at least once. Redelivery after a job finishes can trigger another
read. Constrain high-volume sources to security-relevant changes and coalesce
bursts before forwarding. The receiver has no durable event-ID ledger.

### Verify a real delivery

Use a disposable scope and record the connector ID, a resource with a known
before/after value, a control resource that stays unchanged, and the previous
successful sync time. Trigger one reversible change using the provider's own
management plane. For Azure, remove the test SSH allow from the subnet while
the NIC still allows it. For GCP, use a test firewall rule on the network
owner's project. A service-project-only feed cannot see host-project changes.
For OCI, route the documented Virtual Network security-list, route-table,
internet-gateway, NSG, subnet, public/private IP and VNIC changes to the
compartment relay; include completed Compute VNIC attach/detach events.
Keep periodic reads for operations without a corresponding provider event.
[OCI event types](https://docs.oracle.com/en-us/iaas/Content/Events/Reference/eventsproducers.htm)

Record the provider event ID/time, relay invocation and receiver response.
Confirm that an event-triggered sync of **that connector** finished after the
event and that the changed resource and control have their expected values.
For graph verification, wait for the worker publication and query both paths.
Record any separate serving replica lag. A manual refresh exercises another
trigger; use it for diagnosis only after recording the event-only result.
Restore the test configuration and verify the reverse change the same way.

## Adding a provider

Keep provider message parsing in `deploy/change-events/`, inventory reads and
normalization in `internal/collect/<provider>/`, posture checks in
`internal/checks/`, and versioned control mappings in
`internal/checks/benchmarks/`. Event-triggered and periodic sync use the same
collector and check registry. A sender supplies only the connector and delivery IDs.

The shared integration fixture in `internal/jobs/change_finding_integration_test.go`
compares its provider list with the public connector schema. Each inventory
connector must demonstrate that a signed event persists the current observation,
a second event updates it, and replaying the first leaves the current value
intact. For AWS, GCP, Azure and OCI, the fixture passes a provider-shaped message
through the shipped relay and TLS webhook. It then drops a notification and runs
the periodic sweep against a due connector. It verifies the asset in storage and,
where the fixture has a finding, the transition from open to fixed and back to open.
The fixture uses real River, PostgreSQL and ClickHouse with controlled inventory
responses. Check provider delivery permissions separately when deploying the relay.
Where the repository maps that check to CIS, the fixture verifies the provider, benchmark,
control and check ID against the embedded matrix.

To replay a change that arrives during a sync, run the focused integration test from the
repository root with Docker and the repository's Linux the graph engine library installed:

```sh
PERF_ENVELOPE_TEST='^TestTrackedProjectFirewallLifecycle$' \
  bash scripts/benchmark-connector-envelope.sh smoke /tmp/vulngraph-firewall-replay
```

Choose a fresh output directory for each run. The `change_after_provider_read` subtest
pauses a GCP fixture after it snapshots the firewall, changes the target, and delivers a
signed notification while River is still running the sync. It checks the retry response,
the persisted schedule, duplicate and out-of-order deliveries, the finding, and the graph
answer through the Cypher HTTP handler and worker RPC. A neighboring VM stays exposed.
The test advances the scheduled retry, correlation debounce and full-sweep tick for fast
feedback. Its duration measures the replay only. Live IAM, ingress authentication,
provider delivery and replica convergence still require a deployed check.

| Connector | Observation exercised | Mapped CIS control exercised |
|---|---|---|
| AWS | IPv4 TCP 22 ingress on a security group | AWS Foundations 7.0.0, 6.3 |
| GCP | Internet SSH ingress on a firewall | GCP Foundation 5.0.0, 3.6 |
| Azure | Internet SSH ingress on a network security group | Azure Foundations 6.0.0, 7.2 |
| Kubernetes | Privileged container on a running pod | Kubernetes 2.0.1, 5.2.2 (workload evidence) |
| Google Workspace | Active user's two-step enrollment | GCP Foundation 5.0.0, 1.3 |
| GitHub | Public repository becomes private | Product check |
| Okta | Observed MFA enrollment changes | Inventory only |
| OCI | Anonymous bucket reads enabled then disabled | Product check, requires the OCI collector |
| Cloudflare | CNAME target changes | Inventory only, requires the DNS connector |

Run these tests against disposable migrated stores with both
`TEST_DATABASE_URL` and `TEST_CLICKHOUSE_URL` set:

```sh
python3 -m unittest discover -s deploy/change-events
go test ./internal/app/webhook ./internal/checks/...
go test -tags integration ./internal/jobs -count=1 -v \
  -run 'TestChangeCasesCoverInventoryConnectors|TestConnectorChangeInventoryLifecycle|TestSignedChangeAcrossRiverFetch|TestAWSRuleEventQueueAcrossRiverFetch'
```

These fixtures substitute normalized provider observations. Provider API
decoding, actual subscription delivery, graph publication and latency need
their own evidence. For a live canary, mutate a disposable resource, observe
its finding or attribute through the public query API, reverse the change and
repeat the query. Record provider change time, event receipt, sync completion
and graph visibility separately.
