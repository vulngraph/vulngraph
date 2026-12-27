<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img alt="Vulngraph" src="docs/images/logo-light.svg" width="420">
</picture>

**The security context layer for your team and your agents: one graph of your cloud, code and identities.**

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/vulngraph/vulngraph/badge)](https://scorecard.dev/viewer/?uri=github.com/vulngraph/vulngraph)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Website](https://vulngraph.ai/) · [Documentation](https://docs.vulngraph.ai/) · [Getting started](https://docs.vulngraph.ai/getting-started/) · [Examples](https://docs.vulngraph.ai/examples/) · [Evaluating it](https://docs.vulngraph.ai/evaluating/) · [FAQ](https://docs.vulngraph.ai/faq/) · [Security policy](SECURITY.md)

</div>

Vulngraph is a self-hosted security graph for your cloud: a map of how your servers, accounts,
permissions, code repositories and software connect, with their findings and change history. It shows
which problems an attacker could actually reach, so you fix those first.

![Demo estate: asked in plain English which repositories ship code to internet-exposed workloads, Vulngraph shows a summary, the generated Cypher and a graph of the acme-corp/ai-gateway repository deploying the ai-gateway service, which is exposed to the internet, then opens the service's card; a second question and Attack paths trace the internet to a web server, its role and the admin role that role can escalate to; the assistant explains the path. Sped up; the model's thinking time is cut](docs/images/hero-dark.gif)

Apache-2.0 and self-hosted, with an embedded web UI, on ClickHouse with in-memory graph traversal
([query measurements](https://docs.vulngraph.ai/performance/query-measurements/), [sizing](https://docs.vulngraph.ai/performance/sizing/)).

People use the web UI and read-only Cypher. Product security traces software and repositories to exposed workloads;
cloud security investigates posture, identities and access paths; detection and response runs scheduled graph
detections, investigates changes and reviews proposed actions with evidence.

- **See why a finding matters.** Findings are ranked by modeled exposure, exploitability and blast radius, with the evidence and relationships behind each score.
- **Investigate across systems.** Which exposed workload can reach an administrator role? Where is a vulnerable package running, and which repository ships it? Follow those relationships in one graph.
- **Find any asset from what you hold:** a name, ARN, IP or CIDR range, DNS name, image digest or package version. Each row says what it is, where it runs, who owns it and why it is risky; its exposure reads observed or possible, by the same rule as the asset page, never from a public IP alone.
- **Unknown is never clean.** Coverage and observation times show what each finding is based on. A blast radius no current correlation sweep stands behind is unmeasured, not 0; an AWS role's is "at least N"; internet reach without a fresh exposure sweep is unknown, not "contained"; a partial sync names what it did not read.
- **Works without an LLM.** Inventory, graph queries, checks and deterministic scoring incur no inference charges; hosted or local models are optional ([cost controls](https://docs.vulngraph.ai/llm-providers/#controlling-inference-cost)). Built-in investigation chat and natural-language graph queries answer from the rows returned and say what part of the question the graph could not apply. Admins can verify uncertain evidence with audited, read-only cloud calls.

[See it in action](https://docs.vulngraph.ai/examples/), or [run the bundled demo](#quickstart) locally.

## Quickstart

Docker with Compose v2.24+ (CI builds and starts the stack on a 4-CPU, 16 GB runner; no smaller minimum has been measured); AMD64 and ARM64 share one release image tag, and Compose builds natively on either ([CPU architectures](deploy/README.md#cpu-architectures) for image selection).

```sh
git clone https://github.com/vulngraph/vulngraph
cd vulngraph/deploy/docker-compose
docker compose up -d
docker compose exec serve /graph user create --email you@example.com --role admin
```

Open http://localhost:8080, sign in with the password it prints, and add the bundled **demo** connector to
explore a fictional AWS account in a few minutes. The [getting started guide](https://docs.vulngraph.ai/getting-started/)
has every step, including your own cloud, an LLM and production. Read [sizing and measured limits](https://docs.vulngraph.ai/performance/sizing/)
before choosing production resources, and the [pipeline benchmarks](https://docs.vulngraph.ai/pipeline-benchmarks/) for validation.
For production on Kubernetes or AWS ECS, or a one-off scan, see [choosing a deployment](https://docs.vulngraph.ai/deployment-options/).

**Quick scan, no database.** Install the CLI, then check one account from the command line ([quick scan](https://docs.vulngraph.ai/quick-scan/)):

```sh
curl -fsSL https://github.com/vulngraph/vulngraph/releases/latest/download/install.sh | sh
vulngraph scan demo  # or: vulngraph scan aws --region eu-west-1
```

![scan demo runs in the Vulngraph container image with networking disabled, on the fictional Acme account: the three most serious findings in about half a second, then 36 assets and 21 findings](docs/images/quick-scan-dark.gif)

## Connect an agent

Agents get the same evidence over MCP. Claude, Cursor, Codex or your own agent connect with OAuth or an API key,
never with your cloud credentials. With `MCP_OAUTH_ISSUER` set to the URL people reach Vulngraph at, a client
needs only the endpoint, and you approve it in the browser and choose its role:

```sh
claude mcp add --transport http vulngraph https://vulngraph.example/api/mcp
```

Without it, mint an API key under Settings → API Keys and pass it as a bearer token. Settings → MCP has
ready-made configs for Claude Desktop and Cursor ([agent access](https://docs.vulngraph.ai/agent-access/)).

- **Scoped.** Limit each agent to some tools and some cloud accounts; the graph engine hides everything else, Cypher included.
- **A person decides every fix.** An agent proposes a fix as the executor's own plan; a person approves, denies or asks for changes, and other agents can review it. An approved fix runs once, on AWS in a session limited to that action on that resource, for 15 minutes. Every step is audited.

<details>
<summary>Tools, teamwork and team knowledge</summary>

- **Tools:** an estate overview, one-call investigations, read-only Cypher, finding lists and investigation [skills](https://docs.vulngraph.ai/skills/) an admin installed. External agents can use the deterministic tools without invoking a second model inside Vulngraph.
- **Teamwork:** an agent can investigate, ask another agent for a second opinion and work a queue your team hands it. Notes it leaves stay proposed until a person confirms them.
- **Wrong answers become tests:** when an agent or a person finds an answer wrong, `report_incorrect` files it in one queue that stays in your instance. An admin pins a confirmed report as a truth case, and Vulngraph re-checks it live after every deploy and every 30 minutes, so a fixed bug that comes back shows as regressed. A probe that cannot read is unknown, never a pass ([correctness reports](https://docs.vulngraph.ai/correctness/)).
- **What no sync can observe:** teams declare which repo deploys an account, the runbook, the tracker and ground rules such as "never fix in the console". Agents get them on the resources they read, marked `answer` only while the evidence still agrees ([notes and knowledge](https://docs.vulngraph.ai/notes/)).

</details>

![Claude Code asks Vulngraph where to fix a public S3 bucket in LocalStack; a demo ground rule routes it through a second admin and it names the S3 runbook; the asset page shows the critical finding. Sped up; the model's thinking time is cut](docs/images/mcp-where-to-fix-dark.gif)

![Sam, a second admin, approves the agent's proposal; it assumes a dedicated execution role with a per-action session policy (LocalStack does not enforce IAM: call path, not scoping); the finding clears. Sped up; the model's thinking time is cut](docs/images/mcp-approve-and-fix-dark.gif)

## What it covers

Connects to AWS, GCP, Azure, Oracle Cloud, Kubernetes, GitHub, Cloudflare, Okta and Google Workspace, and stays
current through scheduled collection and event triggers from your providers. About 950 posture checks,
68 privilege-escalation techniques, infrastructure as code, package CVEs, runtime context, evidence-backed
prioritisation and scheduled detections. Evaluating an infrastructure graph such as Cartography or a commercial
CNAPP? Each area, with its limits, is in [capabilities](https://docs.vulngraph.ai/capabilities/), and what is next is in the [roadmap](ROADMAP.md).

<details>
<summary>Coverage by area</summary>

| Area | Coverage |
|---|---|
| **Sources** | AWS, GCP, Azure, GitHub; Kubernetes (the cluster the worker runs in, through its own service account, or an EKS cluster read from outside with `mode: eks`; GKE, AKS and OKE only from inside); Okta and Google Workspace identity; Oracle Cloud (object storage, compute, Kubernetes Engine, volumes, networking, Vault, IAM); Cloudflare (DNS records, Access applications and policies, Tunnels). An EKS, GKE, AKS or OKE cluster no Kubernetes connector reads inside is shown as not covered, with why and what to do. [Connecting](https://docs.vulngraph.ai/connecting/) |
| **Posture** | About 950 checks across AWS, GCP, Azure, Oracle Cloud, Cloudflare, Kubernetes and GitHub, mapped control by control to CIS Benchmarks and AWS FSBP. [Coverage](https://docs.vulngraph.ai/cspm-coverage/) |
| **Posture page** | Leads with the failing controls, the resources each fails on and the fix. Clouds you have not connected are out of scope; an admin can mark a resource intended for one check, with a reason and an expiry; PCI-DSS and HIPAA are reported only when you opt in. [Posture](https://docs.vulngraph.ai/capabilities/#posture-checks-and-ciem) |
| **Identity** | 68 privilege-escalation techniques across AWS, GCP and Azure. [CIEM](https://docs.vulngraph.ai/capabilities/#posture-checks-and-ciem) |
| **IaC** | Terraform, Kubernetes manifests and Dockerfiles in connected repositories, judged by the same posture checks as the deployed resource (hundreds settle a Terraform declaration), plus a CI endpoint for Terraform plans. [IaC](https://docs.vulngraph.ai/capabilities/#iac) · [Plans in CI](https://docs.vulngraph.ai/iac-plan/) |
| **Vulnerabilities** | Package CVEs from VM inventories, SBOMs and container images, including registry images no workload runs yet (ECR, Artifact Registry, Azure Container Registry), matched against OSV, CISA KEV and EPSS. [Vulnerabilities](https://docs.vulngraph.ai/capabilities/#vulnerabilities-and-supply-chain) |
| **KEV noise** | A KEV CVE the distribution rates unimportant or negligible for the source package is held below the page band, and its reason names the package. [Prioritisation](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Disk scans** | Opt-in scans of images and VM disks also look for credentials, known malware and your own file rules. [Disk scanning](https://docs.vulngraph.ai/capabilities/#vm-disk-scanning) |
| **Runtime** | Events from the Falco, Tetragon, Sysdig Secure or GuardDuty sensors you already run, attached to the workload they happened on, with container drift and the image findings and exposure of what they hit, on the asset page and given to the assistant and MCP. [Runtime events](https://docs.vulngraph.ai/runtime-events/) |
| **Detections** | GuardDuty, GCP SCC and Defender for Cloud detections are imported as findings. A person can mark a rule as expected; critical events can raise alert-only findings if you opt in. [Runtime](https://docs.vulngraph.ai/capabilities/#runtime) |
| **Prioritisation** | A 0-100 score from blast radius, exploitability and graph context, a "safe to fix" class and an evidence-backed class (`must_fix`, `elevated`, `contained`, `controlled`, `routine`). An asset's risk is the worst score of its open findings. [Prioritisation](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Class evidence** | `must_fix` needs an internet-reachable, exploitable path with a real blast radius, an observed active compromise, or a credential leaked in a public repository that is not known to be revoked. `contained` needs positive evidence of no internet reach (for a vulnerable package, also proof of every place it runs). [Classes](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Findings** | Opens on three tabs: **Urgent** (`must_fix`), **Quick wins** (low-risk fixes with evidence they are not internet-facing or production) and **All**. [Findings](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Cost** | Billed AWS spend from Cost Explorer (actual) by day, service and account, and orphaned or forgotten resources (unattached EBS volumes, unassociated Elastic IPs, snapshots of deleted volumes, unused AMIs, load balancers with no targets, long-stopped instances) priced at list prices where the collected facts allow (estimated), each flagged when DNS still points at it, grouped by category, account, region or type, sortable, filterable and exportable at any size, each with the action and a link to the asset, and a count of billed resources carrying a finding scored 61 or more. An account with no billing data reads "not priced", never $0. Spend that suggests compromise (new or spiking Amazon Bedrock use, new GPU or large EC2 instance families, spend in unused regions) becomes a finding, with related GuardDuty findings attached. [Cost page](https://docs.vulngraph.ai/capabilities/#the-cost-page), [security spend anomalies](https://docs.vulngraph.ai/capabilities/#security-spend-anomalies) |
| **Operations** | Scheduled Cypher detections, Slack and webhook alerts, and an audit trail. [Detections](https://docs.vulngraph.ai/capabilities/#detections-alerting-mcp) |
| **Freshness** | Re-sync every 2 hours by default (quiet connectors back off, up to 12 hours). AWS accounts with CloudTrail writes since their last read, GitHub webhooks, [signed change notifications](https://docs.vulngraph.ai/connector-change-events/) from your cloud providers and API calls enqueue earlier syncs; EC2 security-group rule changes can refresh one group from a queue. [Freshness](https://docs.vulngraph.ai/getting-started/#5-keep-the-data-fresh) |
| **Large estates** | An AWS account or GitHub installation that does not fit one sync's time budget is read least recently read first, so successive syncs cover it in full; a GitHub repository whose default branch has not moved is served from its last read at no rate-limit cost. [Sync coverage](https://docs.vulngraph.ai/capabilities/#sync-coverage-and-connector-health) |
| **Health** | `ok`, `in_progress`, `partial`, `stale`, `pending` or `error` says which syncs left scopes unread: `in_progress` (amber) when only a budget or an unreachable region cut a sync short and every skipped part was read in full within 24 hours, `partial` (red) for anything else. [Health](https://docs.vulngraph.ai/capabilities/#sync-coverage-and-connector-health) |

</details>

## What it is not

Not an agent on your hosts, a SIEM, an auto-remediator or a replacement for your other controls.

<details>
<summary>Details</summary>

- **Not an agent on your hosts.** It reads cloud APIs. It does not watch syscalls or protect a running workload, and it reads VM disks only where you opt in. If you already run Falco, Tetragon, Sysdig Secure or GuardDuty Runtime Monitoring, it can [show their events](https://docs.vulngraph.ai/runtime-events/) on the workloads in the graph.
- **Not a SIEM or an event pipeline.** It tracks inventory, configuration and exposure.
- **Not an auto-remediator.** It proposes fixes and never remediates on its own: only read-only `observe` actions run without a person, and every state-changing action waits for a person's approval ([ADR 087](docs/adr/087-no-autonomous-remediation.md)). A few writes need no per-action approval: opt-in disk scanning creates and deletes tagged snapshots (and on Azure grants and revokes a short read SAS on each snapshot), and the security-group queue reader deletes the messages it has read ([threat model](https://docs.vulngraph.ai/threat-model/)).
- **Not a replacement for your other controls.** It complements them.

</details>

## Security

Vulngraph holds read access to your cloud, so it is built to be a safe thing to run.

- **Read-only by default:** collectors use the read-only grants in [`docs/iam/`](docs/iam); live cloud reads and state-changing actions are admin-gated, and only a person's approval runs a fix.
- **Credential isolation:** connector secrets are encrypted at rest, and the Helm chart isolates opt-in disk reads in a pod with no application encryption key, LLM key or ambient cloud identity ([details](https://docs.vulngraph.ai/security-hardening/#credential-isolation)).
- **Transparent egress:** every outbound connection is [listed](https://docs.vulngraph.ai/configuration/#network-egress); by default the worker sends **each inventoried package's ecosystem, name and version to `api.osv.dev`** and **each monitored domain to `crt.sh`**. No usage telemetry is sent.
- **A written [threat model](https://docs.vulngraph.ai/threat-model/)** sets out what it defends and the trust boundaries.
- **A checkable supply chain:** pinned dependencies and actions, CodeQL, gitleaks and govulncheck on every change, a public OpenSSF Scorecard on `main`, and signed release images with provenance and an SBOM ([verify one](deploy/README.md#verifying-a-release-image)).
- **Report privately** through [GitHub security advisories](https://github.com/vulngraph/vulngraph/security/advisories/new) or [`SECURITY.md`](SECURITY.md). Weighing it up? [Evaluating Vulngraph](https://docs.vulngraph.ai/evaluating/) has a five-minute audit.

## Status and community

Pre-1.0: APIs, the graph schema and config keys may change ([`CHANGELOG.md`](CHANGELOG.md)). The graph, checks,
MCP tools and optional model features ship today; the [roadmap](ROADMAP.md) shows what is next. Contributions are
welcome: [`CONTRIBUTING.md`](CONTRIBUTING.md) covers building from source, the tests and the conventions, and
[`docs/architecture.md`](https://docs.vulngraph.ai/architecture/) the architecture. Questions and ideas go to
[Discussions](https://github.com/vulngraph/vulngraph/discussions), bugs to [issues](https://github.com/vulngraph/vulngraph/issues)
and help requests to [`SUPPORT.md`](SUPPORT.md). See also [`GOVERNANCE.md`](GOVERNANCE.md) and the [code of conduct](CODE_OF_CONDUCT.md).

<details>
<summary>Acknowledgements</summary>

Vulngraph builds on ideas from projects whose maintainers did the hard work first:
[Cartography](https://github.com/cartography-cncf/cartography) for the inventory graph,
[Prowler](https://github.com/prowler-cloud/prowler) and
[ScoutSuite](https://github.com/nccgroup/ScoutSuite) for open source cloud posture checks (Prowler's
compliance mappings are one of the sources behind ours, see [NOTICE](NOTICE)), and
[Steampipe](https://github.com/turbot/steampipe) and [CloudQuery](https://github.com/cloudquery/cloudquery)
for querying cloud APIs as SQL. Vulngraph's code is its own; the inspiration is theirs.

</details>

## License and trademarks

Apache License 2.0 ([`LICENSE`](LICENSE)). Vulngraph is an independent project, not affiliated with or
endorsed by any vendor named here. AWS, Google Cloud, Azure, Oracle Cloud, Cloudflare, GitHub, Kubernetes, Okta, CIS
Benchmarks and other names are trademarks of their owners, used only to describe
integrations. Check IDs prefixed `CIS-` are Vulngraph's own labels, not official CIS
recommendation numbers. See [`NOTICE`](NOTICE).
