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
