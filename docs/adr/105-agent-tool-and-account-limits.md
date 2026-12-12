# ADR 105 — Limit an agent credential to some tools and accounts

**Status:** accepted (2026-12-12)

## Context

An API key or an agent identity carried one thing: a scope (read, write, admin) capped at its
owner's role. An agent that only triages one production account still read every account, every
finding and the whole graph, and could call every tool its role allowed. Cypher made this hard
to narrow after the fact: filtering result rows does not filter a count, a path or an aggregate
computed over nodes the agent should not see.

## Decision

A key or an identity may carry two optional limits, set when it is created and never changed:
`allowed_tools` (MCP tool names) and `allowed_accounts` (account ids as the inventory records
them). Missing means unlimited. An empty list is refused by the service and by a `CHECK` on the
table, so no reader can take it to mean "nothing" while another takes it to mean "all".

- **Only MCP.** `RequireAuth` refuses a limited credential on every route but `POST /api/mcp`.
  The REST API has no per-route account handling, so a limited credential does not reach it.
- **Tools.** The MCP handler leaves tools outside `allowed_tools` out of `tools/list` and refuses
  them on `tools/call`. The names are checked against the registered tools at creation.
- **Accounts travel in the context.** `RequireAuth` puts the accounts on the request context
  (`internal/estatescope`), and the serve pod sends them to the worker on every graph RPC as a
  header (`X-Graph-RPC-Accounts`). A malformed or empty header is refused, never read as the
  whole estate. The worker echoes the accounts it applied (`X-Graph-RPC-Accounts-Applied`) and
  the serve pod refuses an answer that does not, so a proxy or an older worker that drops the
  header cannot widen the read.
- **The graph engine hides nodes, not rows.** `graphnative.RunOptions.Visible` is a per-snapshot
  bitset; a hidden node is skipped at the three places a run reaches a node: a label scan, a
  lookup by id, and an edge expansion. Counts, variable-length walks, shortest paths and
  aggregates therefore never see it. Nodes with an `account_id` are shown when it is one of the
  accounts. The data-classification nodes and the internet node are fixed and shown. Other
  labels without an account are hidden: repositories, SSO groups, DNS zones and packages (a
  package node exists because some asset runs it, so listing them would list other accounts'
  software). The visibility is cached per snapshot and set of accounts.
- **Fail closed per tool.** Only tools that honour the limit are open to an account-limited
  credential (`mcp.accountScopedTools`): Cypher, schema and examples, asset search, finding lists
  (filtered on the resource's account in ClickHouse), asset context without the cross-account
  blast walk, and the agent's own proposals and queue. A tool added later stays closed until it
  is made to honour the limit and listed. The retained blast adjacency refuses a scoped read.
- **Changes stay in the accounts.** A proposal is accepted, and carried out, only when the
  connector's execution account (the AWS account in the execution role ARN, the GCP project, the
  Azure subscription) is one of the accounts; the check runs again before the change, as the
  connector may have changed. Another agent's proposal is open to a limited agent (to read or
  review) only when its change runs in one of the accounts. A limited agent is offered and can
  claim only work a person addressed to it, or the decisions on its own proposals: the open pool
  and other agents' review requests can name anything.

## Consequences

- One agent can be given one account, read-only, with three tools, and nothing it calls can
  return another account's nodes, assets or findings.
- Node scores (`score`, `internet_hops`, `max_score`, `privesc_count`, `toxic_combo`) are computed over the whole estate, so a
  limited agent can see a score that reflects a path through an account it cannot see. The score
  is shown; the path is not.
- A limited credential cannot use the REST API or the tools that do not honour the limit
  (`get_estate_overview`, `investigate_resource`, `get_finding_context`, live cloud reads and
  others). Extending one means filtering its reads and adding it to the list, with a test.
- Limits are fixed at creation. Changing them means a new key or identity, so the audit trail
  names one set of limits per credential.
