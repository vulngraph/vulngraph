# Detection and response

## Give a detection the context to investigate it

Vulngraph supports scheduled Cypher detections, Slack and webhook alerts, graph investigation,
and proposed responses with human approval. These workflows operate on collected inventory,
configuration, findings and relationships.

It is a security context and investigation layer. It does not ingest every cloud event, replace
a general log SIEM, or observe process execution like host EDR.

## A practical workflow

1. **Define a relationship worth watching.** Start from a [tested graph query](../queries.md)
   and the relationships your connectors actually observe.
2. **Run it on a schedule.** Configure the detection and an alert channel. Detection
   freshness depends on both its schedule and the freshness of the source graph.
3. **Investigate the result.** Open the finding or graph path. Inspect the affected assets,
   identity relationships, changes and available evidence.
4. **Verify uncertain evidence.** Where supported, an administrator can make an audited,
   read-only cloud call through the product. Optional model explanations remain advisory.
5. **Review a response.** A person approves a supported state-changing action before it
   executes. API keys cannot approve their own proposals. Check the execution result and
   subsequent source observation to confirm the outcome.

## Keep the authority boundary explicit

Connectors start with read-only access. Optional model features may explain findings or
propose actions; they do not grant the model independent cloud authority. The executor,
human approval and configured provider permissions control supported actions.

The audit trail records security-sensitive events including live cloud reads, approvals and
executions. It is not a per-call audit of every ordinary inventory read. A custom approval
webhook receiver is outside the built-in executor's checks; review its own authorization.

See [what is recorded](../security-hardening.md#what-is-recorded), the
[approval webhook boundary](../security-hardening.md#approval-webhook), and
[reasoning and governance](../capabilities.md#reasoning-and-governance).

## Bring an agent to the investigation

External agents can query deterministic MCP tools with an application-scoped API key.
Standard MCP OAuth, per-agent account/project data restrictions and a general continuous
agent runtime remain roadmap items. Use [agent access](../agent-access.md) to distinguish
current interfaces from planned capabilities before connecting an autonomous client.

[Explore the demo](../examples.md) or [review deployment hardening](../security-hardening.md).
