# ADR 104 — Agents propose fixes and carry out approved ones through a queue

**Status:** accepted (2026-12-12) · within ADR 087 (no autonomous remediation)

## Context

Agents connected over MCP could read the estate and, with `execute_action`, run a fix if a second
admin had minted a grant for that exact change. The grant lives ten minutes, so a person had to
approve while the agent waited, and nothing connected the agent's reasoning to the person's
decision. An agent had no way to put a fix in front of a person, to learn what the person decided,
to change the fix when asked, or to ask another agent to check it. People had no way to hand an
agent work.

ADR 087 is unchanged: only a person's explicit yes runs a state-changing action.

## Decision

A new domain, `agentwork`, holds three things in Postgres:

- **Proposals.** An agent proposes a fix with the same connector, action and params the executor
  takes. The executor resolves them at submission (`DescribePlan`), so a proposal that could not
  run is refused with the reason, and the proposal stores the rendered plan and its hash. A
  revision supersedes the one before it; any approval of the old revision is void.
- **Reviews.** A second opinion on one revision, from an agent other than the proposer.
- **Work items.** The queue: `investigate` items people hand to agents, `review` requests, and
  `proposal_decided` items that tell the proposing agent what a person decided. An item is
  addressed to one agent or any; a review excludes the proposer. An agent claims an item for a
  30-minute lease; items expire after 7 days.

An agent is named by its credential: `identity:<id>` for a registered agent identity (its access
tokens change on every exchange) or `key:<id>` for an API key.

**A person decides, on a session.** Approve, deny or ask for changes is admin-only and
session-only (`RequireSession`); a deny or a request for changes needs a reason. Nobody decides a
proposal their own credential made. Approving re-resolves the plan and refuses when it no longer
reads as proposed. An approval records the approver, their authority version and an expiry
(`AGENT_APPROVAL_TTL`, 24 hours by default, at most 7 days).

**The agent carries it out, through the executor.** `execute_proposal` moves an approved,
unexpired proposal to `executing` with a conditional update, so it runs once. It then calls
`executor.ExecuteApproved` with the stored approval. The executor refuses unless the approver
still exists, is enabled, is an admin, has the same authority version and has held admin for the
minimum age, and the plan resolves to the same hash. It then mints a grant for that approver and
runs the change through `Execute`, so every existing check applies: the executor's principal (the
agent's owner) differs from the approver, the grant is spent once in the ledger, and the intent
row is written before the cloud call. A refusal or a failure is final for that revision.

**Why a stored approval rather than a token.** A grant token handed to the agent would have to sit
at rest until the agent picked it up, and would outlive the ten-minute grant TTL that bounds a
leaked token. The stored approval is not a credential: it is useless without the agent's own
credential and the executor's checks, and revoking or demoting the approver voids it.

**Credentials scoped to the change.** Every execution assumes the connector's execution role with
an inline session policy for that action's calls on its one resource, for 15 minutes, under a
session name naming the action; GCP impersonation tokens live 10 minutes. This applies to every
path, not only agents.

`internal/app/mcp/tools_agent.go` joins the files allowed to build an `ExecutionRequest`
(`TestOnlyHumanTransportsBuildExecutionRequests`), with `RequireGrant` set.

## Consequences

- Nothing an agent writes here changes a score, a finding or a suppression.
- A person approves a plan, not an intent: if the connector's configuration changes the plan, the
  approval does not carry over.
- Agent-to-agent review needs each agent to have its own credential; reviews by the proposer are
  refused.
- Per-agent estate and tool scoping, and MCP OAuth, are separate work.
