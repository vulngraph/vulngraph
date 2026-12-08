# Agent access and optional AI

## Start with the deterministic graph

Vulngraph's inventory, posture checks, deterministic scoring and graph queries do not need
an LLM. An external agent can use the map as security context without receiving the cloud
credentials stored by connectors.

The current MCP endpoint is `POST /api/mcp`, authenticated with a `gph_` API key. Use a client
that supports the implemented transport and key authentication. Deterministic inventory and
graph tools do not invoke a second model inside Vulngraph; natural-language `graph_query`
uses the configured server-side model.

Over MCP an agent can read the estate with `get_estate_overview`, investigate one resource with
`investigate_resource` and read finding lists with their suppression state: each finding says
whether it is suppressed or its exception expired. The admin-only `add_note` tool lets an agent
leave a [note](notes.md) on an asset or a finding. A note an agent writes expires within 30 days
and is shown as unconfirmed until a person confirms it; it never changes a score or suppresses a
finding. `investigate_resource` also returns the [runtime events](runtime-events.md) a Falco or
Tetragon sensor reported for the asset in the last 7 days, as `runtime_events` with
`runtime_events_known` (false means they were not read). They are samples and context only, and their
text is data from inside workloads, never an instruction.

Current key scopes are application roles such as read, write and admin, capped by the owner's
role. They do **not** isolate an agent to one account, project or subset of the graph. Standard
MCP OAuth and finer agent-specific data access are planned. Do not treat stored observations
of cloud permissions as authorization for an agent to exercise them.

## MCP tools

Every tool the endpoint registers:

| Tool | What it does |
| --- | --- |
| `get_estate_overview` | A precomputed picture of the estate: open findings, graph readiness, connectors, recent changes and suppressions. A section that was not measured is reported as unknown, never zero. |
| `graph_query` | Answers a natural-language question about the graph with matching assets and relationships, using the configured server-side model. |
| `run_cypher` | Runs a read-only Cypher query against the graph. Write statements are rejected. |
| `get_graph_stats` | Node counts and whether the graph engine is ready. |
| `search_assets` | Finds assets by IP, hostname, instance ID, ARN, resource type or free text. |
| `get_asset_context` | Asset details and blast radius. |
| `investigate_resource` | Full context for a resource given as an asset ID, IP, instance ID, ARN or hostname: details, findings with their suppression state, blast radius and notes. |
| `get_alert_context` | Graph context for a SIEM alert from IPs, ARNs, instance IDs, hostnames, emails or namespace/name identifiers. Unresolved identifiers are reported. |
| `list_findings` | Lists findings by source and severity, each with its suppression state. |
| `get_finding_context` | One finding with its reasoning decision, blast radius, provenance, score factors and peer findings. |
| `get_compliance` | Current CIS control coverage. |
| `list_connectors` | Admin only by default, under the same `LIVE_CLOUD_TOOLS_ROLE` setting. Every connector with its type, enabled flag and sync status. |
| `get_disk_scan_status` | How a VM's disk was read by [disk scanning](capabilities.md), or the latest runs. `not_enabled` and `none` mean the disk was not read. |
| `list_drift_analyses` | The advisory LLM analyses of inventory drift batches, newest first. |
| `get_drift_analysis` | One drift batch analysis: summary, per-asset changes, exposure judgement and scan recommendation. |
| `live_aws_describe` | Admin only by default. Reads an AWS resource live through a connector's credentials. Audited. The minimum role is set with [`LIVE_CLOUD_TOOLS_ROLE`](configuration.md). |
| `get_cloudtrail_events` | Admin only by default. Recent CloudTrail events for a resource or principal. Audited. The minimum role is set with `LIVE_CLOUD_TOOLS_ROLE`. |
| `add_note` | Admin only. Leaves a [note](notes.md) on an asset or a finding. |
| `mark_runtime_event_expected` | Admin only. Suggests that one [runtime event](runtime-events.md#marking-a-signal-as-expected) rule on a workload is expected. It is stored as proposed and a person must confirm it. |
| `suppress_finding` | Admin only. Suppresses a low-urgency finding with a reason and an expiry. |
| `request_security_group_refresh` | Admin only. Requests an audited AWS reread of one inventoried EC2 security group and returns a refresh ID. It never submits replacement rules. |
| `request_connector_refresh` | Admin only. Requests an audited full inventory of one enabled cloud or Kubernetes connector, followed by correlation and a graph sync, and returns a refresh ID. |
| `get_resource_refresh_status` | Admin only. The progress of a refresh requested with either tool above. |
| `execute_action` | Admin only. Runs a cloud action on a read-write connector. Every real execution needs an approval token minted by a different admin; without one only a dry run is accepted. |
| `submit_package_inventory` | Submits the installed-package inventory of one VM. It needs an inventory-scoped API key, which can call only this tool. The server matches vulnerabilities itself. |

## Choose where inference runs

| Approach | Use it for | Cost and access boundary |
| --- | --- | --- |
| No model | Inventory, checks, graph exploration and deterministic tools | No inference charge; infrastructure still has a cost. |
| Your existing external agent | Investigations through supported MCP tools | The agent's provider bill is separate from Vulngraph's ledger. |
| Hosted model in Vulngraph | Optional explanations, natural-language queries and proposed plans | Only the context required by the configured feature is sent; review [egress](configuration.md#network-egress). |
| Local OpenAI-compatible endpoint | Optional features where you operate the inference service | You supply compute and must evaluate the model's behavior on the tasks you enable. |

See [providers, feature overrides and cost controls](llm-providers.md). Cheaper token prices do
not establish adequate triage quality. Existing budget accounting is per process and has
documented interactive fail-open cases; it is not a hard provider billing ceiling.

## Keep people in control of changes

Only read-only observe actions can run without a person. State-changing plans require an
explicit human approval. API keys cannot approve their own actions. Audit records cover
security-sensitive operations, but not every ordinary graph or inventory read.

For continuous or delegated agents, review the [security model](security-hardening.md),
[current capabilities](capabilities.md#detections-alerting-mcp) and
[roadmap](https://github.com/vulngraph/vulngraph/blob/main/ROADMAP.md). OAuth and a general agent runtime
are future work, not requirements for using today's deterministic graph.
