# Product security

## Follow the product from code to cloud

A package finding is more useful when you can identify its running workloads, their exposure,
and the repository that deploys them. Vulngraph brings those observations into one graph so
product security engineers can investigate architecture and prioritize changes with context.

Use it to answer questions such as:

- Where is a vulnerable package running, and which affected workloads are internet-facing?
- Which repository declares this service, role or Kubernetes workload?
- What identities and resources are connected to an exposed component?
- What changed in the observed configuration since the previous collection?

## A practical investigation

1. **Connect the relevant sources.** Add cloud, Kubernetes and GitHub scopes with the
   [documented grants](../connecting.md). Enable only the optional scans you need.
2. **Find the affected software or service.** Search inventory or open a finding. Review
   the package version, source observation and severity evidence.
3. **Follow its relationships.** Use the graph explorer or [saved Cypher queries](../queries.md)
   to inspect running workloads, deployment relationships, network exposure and identities.
4. **Assess the finding in context.** Check the modeled path and evidence confidence. Confirm
   consequential assumptions before using a proposed change in production.
5. **Act with an owner.** Share the finding and supporting path. Supported executable plans
   require an explicit human approval; a graph relationship alone is not authorization.

![Asset details and related findings in the bundled demo](../images/asset-detail-dark.png)

## What the map establishes

Repository and IaC relationships use observed declarations and deterministic keys. Package
inventories can come from SBOMs, container images, VM inventory or explicitly enabled disk
scanning. These sources have different coverage and update costs.

A declaration is evidence of intended configuration, not proof that a deployment happened.
Network edges model configuration, not successful packet delivery. Data sensitivity labels are
heuristics over names and tags, not content inspection. Use the
[capability details](../capabilities.md) and [known limitations](../known-limitations.md)
when deciding what needs an independent check.

## How it fits your work

Vulngraph supplies a shared architectural map for security reviews, vulnerability investigations
and change analysis. It complements source review, application testing and runtime controls.
Cloud security engineers can maintain platform posture while product security engineers trace
the particular software, permissions and deployment paths relevant to their product.

[Try the demo investigations](../examples.md) or [connect your first environment](../getting-started.md).
