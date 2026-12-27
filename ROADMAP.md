# Roadmap

Where Vulngraph is heading. This is direction, not a promise: there are no dates, one maintainer sets the
order, and items move as people use it. What exists today is in [`docs/capabilities.md`](docs/capabilities.md)
and what it gets wrong is in [`docs/known-limitations.md`](docs/known-limitations.md). To weigh in, open a
[discussion](https://github.com/vulngraph/vulngraph/discussions) or an issue.

## Where it is aiming

The goal is a self-hosted security graph alternative for teams evaluating infrastructure
graphs and commercial CNAPPs: inventory, identity, vulnerabilities, exposure, code and change history
connected in one living map. Fast updates after a change and low operating cost are priorities.
People and agents should be able to investigate through read-only access, with evidence for each
answer and an explicit account of what is stale, missing or only modeled. Human-approved remediation
is an optional layer.

Efficiency means low work per observed change and per useful investigation, measured together with
correctness and time to a usable graph. It does not mean making an LLM inspect every asset. The current
Go, ClickHouse, Postgres and native graph stack remains the implementation; a language rewrite is not
an established performance improvement. See [sizing evidence](docs/performance/sizing.md) and
[inference cost controls](docs/llm-providers.md#controlling-inference-cost).

| Area | Today | Gap to close |
|---|---|---|
| Sources | AWS, GCP, Azure, Oracle Cloud, Kubernetes, GitHub, Cloudflare, Okta and Google Workspace | Vercel and Scaleway, and deeper Oracle Cloud and Cloudflare coverage ([connector sequence](#connector-sequence)) |
| Posture checks | About 950 checks across AWS, GCP, Azure, Oracle Cloud, Kubernetes, Cloudflare and GitHub, mapped control by control to CIS Benchmarks and AWS FSBP ([coverage](docs/cspm-coverage.md)), and 64 of them labelled with the MITRE ATT&CK technique whose exposure they flag ([ATT&CK coverage](docs/attack-coverage.md)) | Broader Azure and GCP service coverage (including more Terraform resource types), and the Oracle Cloud controls still without a check |
| Identity (CIEM) | 68 escalation techniques, Okta and Google Workspace | Fewer over-counted paths ([limitation](docs/known-limitations.md)) |
| Vulnerabilities | Packages from VM inventories, SBOMs and container images (also registry images in ECR, Artifact Registry and Azure Container Registry), matched to OSV, KEV and EPSS. Opt-in disk scanning of Linux VMs on AWS and Azure (ext4 and XFS), optionally also reading language packages and searching files for credentials, known malware and custom rules (including three opt-in [cryptominer starter rules](docs/malware-rules/README.md)), or packages sent by your own agent | Disk scanning on GCP, more filesystems and layouts, data volumes, a broader vetted malware rule set, and proof against real disks and registries, not only synthetic ones |
| Attack paths | Internet exposure graded from security groups, Azure subnet and NIC NSGs, GCP firewall rules and effective firewall policies, and Oracle Cloud security lists and NSGs; identity and supply-chain paths | AWS network ACLs in reachability, and lateral paths beyond security-group references |
| Data (DSPM) | Sensitive-store ranking by exposure | Deeper classification |
| Code to cloud | Repository to service to image to package | More deployment sources |
| Freshness | Scheduled sync, GitHub webhooks, [signed change notifications](docs/connector-change-events.md) from GCP Pub/Sub, Azure Event Grid or your own sender, an AWS queue that refreshes one EC2 security group after a rule change, refreshes an assistant can request, and drift analysis of what changed | Refreshing one resource for more than security groups, and a measured time from a cloud change to a visible graph |
| Runtime context | Falco and Tetragon events from your own forwarder, attached to Kubernetes workloads, pods and clusters, shown on asset pages and to assistants as sampled context ([docs](docs/runtime-events.md)) | Tracee, and using runtime evidence in scoring (below) |
| Agents | MCP endpoint with an estate overview, one-call resource investigations, suppression state, notes and refresh requests; MCP clients connect with OAuth (Vulngraph as the authorization server, [ADR 106](docs/adr/106-mcp-oauth.md)) or application-role API keys, optional workload-identity sign-in for agents, live verification, advisory drift analysis. Agents propose fixes for a person to decide, revise them, ask other agents for second opinions, work a queue people hand them, and carry out approved fixes (on AWS in a session limited to that action and resource) ([ADR 104](docs/adr/104-agent-proposals-and-queue.md)). Keys and agent identities can be limited to some MCP tools and some cloud accounts, enforced in the graph engine and every tool open to them ([ADR 105](docs/adr/105-agent-tool-and-account-limits.md)). What an agent writes is stored as proposed until a person confirms it | Delegation to an organisation's own IdP as the MCP authorization server, account limits on the remaining tools and durable investigation runs; general runtime remains [proposed](docs/adr/085-agent-runtime.md) |
| AI | Optional providers, plain-English queries, chat, fix proposals, reasoning cache and usage budgets | Validate cheaper models by task, measure quality beyond small golden sets, and keep agent memory separate from current observations |
| Performance | Measured query/source improvements and a bounded production correlator, with scoped million-asset evidence | Lower unchanged-sync write cost, bound retained collector/graph inputs and validate sustained mixed workloads |

## Next

- **Refresh only what changed.** Provider change notifications arrive today, but all except the EC2
  security-group queue start a full sync of the connector. Extend the single-resource refresh to more
  resource types and providers, with the derived relationships, and keep periodic full reconciliation
  for missed events, permission changes and deletions.
  Measure source event → admitted job → persisted observation → usable graph, including p95/p99,
  duplicate/out-of-order delivery, bursts, throttling and recovery.
- **Reliable answers from the living map.** Distinguish stale relationships from absent ones when
  collection fails; expose coverage and source-generation information. Independent source queries and
  an atomic graph swap do not alone establish a coherent cross-table observation generation.
- **Cost proportional to change.** Evaluate separate liveness observations and content updates before
  replacing today's full restamps. Bound collector results and rule-specific context while preserving
  deletion proofs and cross-account relationships. Validate with successful throughput, freshness,
  whole-process memory, database work and recovery, not only isolated query latency.
- **A dependable agent interface.** Extend account limits ([ADR 105](docs/adr/105-agent-tool-and-account-limits.md))
  to the tools that refuse a limited credential today, and let an organisation's IdP act as the MCP
  authorization server alongside Vulngraph's own ([ADR 106](docs/adr/106-mcp-oauth.md)). Agents should receive compact evidence and
  coverage, with query and inference budgets.
- **Measured inference choices.** Reuse unchanged reasoning, start investigations from relevant changes,
  and compare cheaper models on the same tasks. Report cost per correct answer, retries and missed risks;
  a low token price or a structurally valid response is not quality proof.
- **Network reachability.** Apply AWS network ACLs to exposure, which already reads security groups,
  Azure NSGs and GCP firewall policies, and model lateral paths that a CIDR rule, an NSG or a firewall
  rule allows.
- **EKS Pod Identity.** Collect associations so attack paths continue from a pod to its role.
- **Disk scanning, second pass.** GCP existing snapshots, an image-baseline scan shared by instances from one
  image, LVM, and data volumes. The first pass is documented in [`docs/capabilities.md`](docs/capabilities.md).
- **Split the worker's roles.** Available on `main`: `GRAPH_LANES` (which lanes a worker process takes),
  the remote graph (enrich and respond workers read the graph engine over RPC), graph engine replicas
  (Helm `engine.enabled`, ECS `engine_service_enabled`) and graph snapshots in S3. Next: snapshots in GCS,
  a Helm and ECS service per remaining role, and sync, enrich and respond pools that autoscale, with sync
  work split per account. Unset settings keep today's single worker. The layouts are in
  [`docs/architecture-scaling.md`](docs/architecture-scaling.md).

## Later

- **Runtime evidence in scoring.** Use "this package is actually loaded" from the Falco and Tetragon
  events Vulngraph already receives as a reachability signal. Events are context only.
- **More identity sources** beyond Okta and Google Workspace.
- **Quality measurement** for the model's proposals: larger evaluation sets, run in CI.

## Connector roadmap: identities, access and change evidence

Connector work should extend a common model of principals, resources and access, rather than create
isolated inventories. Existing source coverage is in [capabilities](docs/capabilities.md) and the
[connector guide](docs/connector-sdk.md). The following are directions, not promises that every
relationship or event source already exists:

| Priority area | Security question | Evidence a connector needs to contribute |
|---|---|---|
| Cloud identity and workload access | Which workload or person can reach which resources, under what conditions? | Stable principal/resource IDs, policy provenance, trust/federation conditions, permission-change and revocation evidence |
| Workforce identity | Which people and groups own or can access a service? | Membership and role assignments, identity mappings, ownership, observed time and complete-enumeration boundaries |
| Code and delivery identity | Which repository, workflow or installation can change a deployed service? | Repository/workload lineage, token and installation scope, declarations distinguished from observed execution, revocation and partial-read handling |
| Kubernetes and runtime context | Which service account, workload and image participate in the path? | Workload identity, RBAC, cloud mappings and optional evidence from existing sensors; configured access remains distinct from observed use |
| Data and additional SaaS | Which identities can access a sensitive resource? | Resource ownership, access policy and classification provenance; explicit limits on customer/tenant/application semantics |

For each addition, register its workload and budgets, then verify pagination, throttling, denied reads,
duplicates, deletion/reappearance and cross-source identity matching. Measure initial collection and
incremental change cost. An event feed needs replay and reconciliation; a missing event cannot prove
that an identity or permission was removed. Prioritize connectors that answer a concrete security
question or close a documented blind spot.

## Agent access: observed permissions and granted authority

The graph centralizes visibility into access. It is not an authorization server that grants an agent
the cloud permissions drawn in the graph. Cloud credentials stay with their configured service;
agents use Vulngraph's API/MCP surface under separately granted authority.

Today, keys have application-level read/write/admin roles (or the restricted package-inventory role),
and the key owner's current role caps their authority. Live cloud tools are role-gated and audited.
Cloud changes through MCP require a person's approval of the specific plan. A key or agent identity can be
limited to some MCP tools and some cloud accounts; the graph engine hides other accounts' nodes from Cypher,
and tools that cannot honour the limit refuse such a credential
([ADR 105](docs/adr/105-agent-tool-and-account-limits.md)). MCP clients can connect with OAuth, a person
approving each one on a consent page ([ADR 106](docs/adr/106-mcp-oauth.md)). A general agent-run ledger
remains planned work. An optional, off-by-default sign-in lets an agent exchange its platform's workload
identity token for a short-lived key-equivalent token ([ADR 100](docs/adr/100-federated-agent-sign-in.md)).

The target access contract is a named, revocable agent/client identity, an accountable owner, explicit
tool and estate permissions, bounded queries and spend, and an audit trail of scope decisions, tool
calls, evidence/source versions and outcomes. Apply the same data restrictions to direct Cypher and
ordinary tools; an allowlist shown to a model is not server-side enforcement. Credentials and raw
secrets must not be copied into audit records. Model-generated memories remain attributed assertions
linked to observations, not permission grants or authoritative current-state facts.

## Not planned

- **A host agent or runtime sensor of our own.** It reads cloud APIs and, where you opt in, disk snapshots.
  It does not watch syscalls.
- **Autonomous remediation.** Fixes stay proposals that a person approves.

## Connector sequence

Oracle Cloud and Cloudflare connectors ship today; [capabilities](docs/capabilities.md) says what each
reads. What is left on them, and the two connectors after:

| Connector | First question and implementation | Acceptance |
|---|---|---|
| Oracle Cloud (shipped, extending) | Inventory, tenancy discovery and CIS Foundations checks exist. Remaining: database inventory, deleted buckets and users (a listing that stops showing them proves nothing today), Kubernetes Engine workload exposure, and the unused-credentials control. | A two-compartment lifecycle run in a disposable tenancy through the public graph API: retire a terminated VM in one compartment, deny the listing of the other, and verify its VM survives. Record collection, correlation and graph visibility times separately. |
| Cloudflare (shipped, extending) | DNS records with dangling-record checks, Access applications with their routes and policies, and tunnels with their public hostnames exist. Hostname coverage by Access applications is joined for whole-host destinations. Remaining: compare tunnel path regular expressions with Access paths, read who a policy admits beyond the kind of selector, and Worker routes. | Cover overlapping host/path applications, a bypass exception and a denied policy read. DNS alone cannot establish that an origin is reachable. Verify the result again after the policy changes. |
| Vercel | Which commit is serving this production domain? Collect team-scoped projects, deployments and domain aliases. Join to a repository using provider IDs and verified commit evidence. On a signed promotion event, reread the current deployment and alias. | A preview leaves the production answer unchanged. Promotion changes the answer. Rollback restores the prior commit. Missing Git metadata stays unknown. |
| Scaleway | Which instances have a public address and a security-group rule permitting ingress? Start with project and zone scope, instances, public IP attachments and effective rule ordering. Inventory periodically. Evaluate Audit Trail coverage and available delivery mechanisms before promising event latency. | Two projects and two zones; duplicate names remain distinct, denial preserves the sibling inventory, removing the allow rule clears the exposure. Measure change-to-graph time in a live project. |

Each connector begins with a read-only identity, a paginated initial sync and a periodic reconciliation. Measure observed change through public query results, including the negative case. [Vercel promotion events](https://vercel.com/docs/webhooks/webhooks-api) · [Cloudflare Access applications](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/) · [Scaleway Audit Trail API](https://www.scaleway.com/en/developers/api/audit-trail/)

### Additional security data in the provider SDKs

| Provider | Read surfaces to evaluate after the first connector slice | Question they can help answer |
|---|---|---|
| Vercel | Access groups, group members and assigned projects; deployment checks and check runs; project firewall configuration and IP bypasses; integration installations, log drains and Secure Compute project connections. | Which groups have access to the project serving a domain? Which checks ran for the deployed version? Where is project telemetry forwarded? |
| Cloudflare | Access service tokens; tunnel connections; Worker routes, deployments and versions; R2 managed and custom domains; account members, roles, API token policies and zone rulesets. | Does a hostname route to a Worker or tunnel origin, and which Access policy covers its path? Which principals have permission to change that configuration? |
| Scaleway | IAM users, groups, applications, API-key metadata, policies and rules; load-balancer ACLs, VPCs, Kapsule clusters and registry images; managed database ACLs and privileges; serverless function/container domains and triggers; key and secret metadata; Audit Trail events. | Which automation identity can change an exposed workload? Which database ACL admits a client, and which registry artifact can be tied to the deployed workload? |

Vercel publishes a TypeScript SDK and an OpenAPI document. The Go worker can use the documented read endpoints directly. Cloudflare and Scaleway publish Go clients. Evaluate permissions, plan entitlements, pagination, API version stability and usable relationship IDs per endpoint. Use field allowlists for metadata such as token scope, key ID and drain destination host. Keep credential values and drain URL credentials out of inventory. Audit-event availability and latency need live evidence for each service before enabling change-triggered collection.

Inspected sources: [Vercel OpenAPI operations](https://github.com/vercel/sdk/blob/b20af696767420829166ab01f4dd8407bd5cb6c3/vercel-spec.json), [Cloudflare Go SDK services](https://github.com/cloudflare/cloudflare-go/tree/08b721e253f34fed956bfad978b71f0eed919377), [Scaleway Go SDK services](https://github.com/scaleway/scaleway-sdk-go/tree/f22896319815dc74d3aafdcaa78ff89099015463/api).
