# Cloud security

## Investigate posture in its architectural context

Vulngraph combines cloud inventory, posture checks and modeled access paths. An exposed
resource, a permissive role and a vulnerable package can be examined together instead of
as unrelated findings.

The core inventory, CSPM checks, graph traversal and deterministic scoring run without an LLM.

## A practical workflow

1. **Establish coverage.** Configure read-only connectors and review which accounts,
   projects, subscriptions and services they can read. See [connecting](../connecting.md).
2. **Review posture.** Inspect findings and the observed fields behind them. The
   [CSPM coverage matrices](../cspm-coverage.md) show which controls are implemented.
3. **Follow identity and exposure paths.** Inspect the relationships around the affected
   resource and distinguish confirmed observations from possible or incomplete evidence.
4. **Prioritize consequential changes.** Use the finding's context, modeled blast radius
   and exploitability information to choose what to investigate and fix first.
5. **Recheck after a change.** Enqueue a sync when appropriate, allow collection and graph
   processing to complete, and verify the updated observation rather than relying on an approval alone.

![Identity inventory in the bundled demo](../images/identity-dark.png)

## Freshness is part of the evidence

Scheduled collection is the baseline. CloudTrail write polling, GitHub webhooks, signed provider
change relays (AWS, GCP, Azure, Oracle Cloud, Kubernetes, Okta, Google Workspace and Cloudflare)
and API calls can enqueue earlier syncs; those events still run through collection and correlation
rather than publishing an instant graph update. See [refresh on change](../connector-change-events.md)
and [keeping data fresh](../getting-started.md#5-keep-the-data-fresh).

Missing permissions, failed source reads and expired observations can affect what the map
contains. An absent path is not proof of isolation. See the [known limitations](../known-limitations.md)
for network, identity and freshness boundaries.

## Size for the estate you actually operate

Scope count alone does not describe load. Record asset density, payload size, relationship
fanout, retained versions, concurrent collection and the freshness you need, and validate
representative workloads on your own deployment. Measurements are in [`docs/performance/`](https://github.com/vulngraph/vulngraph/tree/main/docs/performance) in the repo.

[Review the security model](../threat-model.md) before granting access, then
[start with one scope](../getting-started.md).
