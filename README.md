<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img alt="Vulngraph" src="docs/images/logo-light.svg" width="420">
</picture>

**An open-source security graph for product security, cloud security, and detection and response.**

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/vulngraph/vulngraph/badge)](https://scorecard.dev/viewer/?uri=github.com/vulngraph/vulngraph)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Website](https://vulngraph.ai/) · [Documentation](https://docs.vulngraph.ai/) · [Getting started](https://docs.vulngraph.ai/getting-started/) · [Examples](https://docs.vulngraph.ai/examples/) · [Evaluating it](https://docs.vulngraph.ai/evaluating/) · [FAQ](https://docs.vulngraph.ai/faq/) · [Security policy](SECURITY.md)

</div>

Vulngraph is a **self-hosted security graph for your cloud**: a map of how your servers,
accounts, permissions, code repositories and software connect, together with their security
findings and change history. It shows which problems an attacker could actually reach, so
you fix those first.
Product security teams can trace software and repositories to exposed workloads. Cloud security teams
can investigate posture, identities and access paths. Detection and response teams can run scheduled
graph detections, investigate changes, and review proposed actions with evidence.

The goal is fast updates after a change and predictable self-hosting cost. Today, the map updates
through scheduled collection and supported event triggers. It models observed
configuration and relationships; it is not a real-time record of every cloud event. Inspect it in the
web UI, query it with Cypher, or give your own agents read access through MCP. Optional AI features
help explain the evidence and propose fixes. A person approves every cloud remediation.

**The map works without an LLM.** Inventory, graph queries, checks and deterministic scoring do not
incur inference charges. Hosted or local models are optional; external agents can use deterministic
tools without invoking a second model inside Vulngraph. See [inference cost controls](https://docs.vulngraph.ai/llm-providers/#controlling-inference-cost)
and [sizing evidence](https://docs.vulngraph.ai/performance/sizing/), which does not yet include a whole-estate size guarantee.

Evaluating an infrastructure graph such as Cartography or a commercial CNAPP? Start with
[what Vulngraph covers](https://docs.vulngraph.ai/capabilities/), its [limits](https://docs.vulngraph.ai/known-limitations/), and
the [roadmap](ROADMAP.md). Event-driven refresh covers GitHub webhooks, EC2 security-group rule
changes and signed change notifications that request a connector sync. Resource-level event
ingestion for other services and consistently low event-to-graph latency remain work to do;
this is not a claim of instant sync or feature parity with another product.

![On the bundled demo estate, a question typed in plain English becomes a Cypher query and a graph. Attack paths highlights the route from the internet through a web server and its role to an administrator role, with each step labelled. Opening the server shows its risk score and relationships, and the assistant then explains the risk and the confirmed path. The recording is sped up and the model's thinking time is cut](docs/images/hero-dark.gif)

- **See why a finding matters.** Rank findings using modeled exposure, exploitability and blast radius,
  then inspect the evidence and relationships behind the score.
- **Investigate across systems.** Which exposed workload can reach an administrator role? Where is a
  vulnerable package running, and which repository ships it? Follow those relationships in one graph.
- **Put AI to work on the evidence.** Investigation chat, natural-language graph queries and MCP are
  built in. Read-scoped API keys let external agents query inventory without holding your cloud credentials;
  these are application roles, not per-account or per-project data restrictions.
  Admins can verify uncertain evidence with audited, read-only cloud calls.
- **Keep control of changes.** Connectors start read-only. Proposed fixes require human approval;
  an API key cannot approve its own action. Credentials are isolated and actions are audited.
- **Inspect the evidence and its limits.** Coverage, observation times and unavailable results help
  explain what a finding can establish. Some freshness and completeness gaps remain; read the
  [known limitations](https://docs.vulngraph.ai/known-limitations/) before treating an absent path as proof of safety.
- **Choose where it runs.** Apache-2.0, self-hosted, with an embedded web UI and optional hosted or
  local models. [Outbound connections](https://docs.vulngraph.ai/configuration/#network-egress) are documented.

Connects to AWS, GCP, Azure, Kubernetes, GitHub, Okta and Google Workspace, with inventory-only
connectors for Oracle Cloud and Cloudflare.
[See it in action](https://docs.vulngraph.ai/examples/).

## Quickstart

You need Docker with Compose v2.24 or newer and about 6 GB of memory. AMD64 and
ARM64 use the same release image tag, and Compose builds natively on either. See
[CPU architectures](deploy/README.md#cpu-architectures) for image selection and
[sizing and measured limits](https://docs.vulngraph.ai/performance/sizing/) before choosing production resources,
and [pipeline benchmarks](https://docs.vulngraph.ai/pipeline-benchmarks/) for validation.

```sh
git clone https://github.com/vulngraph/vulngraph
cd vulngraph/deploy/docker-compose
docker compose up -d
docker compose exec serve /graph user create --email you@example.com --role admin
```

Open http://localhost:8080, sign in with the password it prints, and add the bundled **demo** connector to
explore a fictional AWS account in a few minutes. The [getting started guide](https://docs.vulngraph.ai/getting-started/) has
every step, and covers your own cloud, an LLM and production. To check one account from the command line
with no database, see [quick scan](https://docs.vulngraph.ai/quick-scan/).

## What it covers

| | |
|---|---|
| **Sources** | AWS, GCP, Azure, GitHub and Kubernetes, plus Okta and Google Workspace identity. Inventory only for Oracle Cloud (object storage, compute, Kubernetes Engine) and Cloudflare (DNS records, Access applications). |
| **Posture and identity** | About 850 checks across AWS, GCP, Azure and Kubernetes, with control-by-control mapping to CIS Benchmarks and AWS FSBP ([posture check coverage](https://docs.vulngraph.ai/cspm-coverage/)), and 66 privilege-escalation techniques across AWS, GCP and Azure. |
| **Vulnerabilities** | Package CVEs from VM inventories, SBOMs and container images, matched against OSV, CISA KEV and EPSS. |
| **Prioritisation** | A 0-100 score from blast radius, exploitability and graph context, with a "safe to fix" class and an evidence-backed "must fix" class. |
| **Operations** | Scheduled Cypher detections, Slack and webhook alerts, an MCP endpoint, and an audit trail. |
| **Freshness** | Re-sync every 2 hours by default (quiet connectors back off, up to 12 hours); GitHub webhooks, [signed change notifications](https://docs.vulngraph.ai/connector-change-events/) and API calls enqueue earlier syncs, and EC2 security-group rule changes can refresh one group from a queue. Collection, correlation and graph publication take additional time ([how](https://docs.vulngraph.ai/getting-started/#5-keep-the-data-fresh)). |

Each, with its limits, is in [`docs/capabilities.md`](https://docs.vulngraph.ai/capabilities/).

## What it is not

- **Not an agent on your hosts.** It reads cloud APIs. It does not watch syscalls or protect a running
  workload, and it reads VM disks only where you opt in.
- **Not a SIEM or an event pipeline.** It tracks inventory, configuration and exposure.
- **Not an auto-remediator.** It proposes fixes. A person approves every state-changing action.
- **Not a replacement for your other controls.** Treat a clean result as clean within what it reads
  ([known limitations](https://docs.vulngraph.ai/known-limitations/)).

## Security

Vulngraph holds read access to your cloud, so it is built to be a safe thing to run.

- **Read-only by default.** Collectors use the read-only grants in [`docs/iam/`](docs/iam). Live cloud
  reads and any state-changing action are admin-gated, and only a person's approval runs a fix.
- **Credential isolation.** Connector secrets are encrypted at rest, and the Helm chart isolates opt-in disk reads in a pod with no
  application encryption key, LLM key or ambient cloud identity ([details](https://docs.vulngraph.ai/security-hardening/#credential-isolation)).
- **Transparent egress.** Every outbound connection is listed in
  [Network egress](https://docs.vulngraph.ai/configuration/#network-egress). By default the worker sends **the ecosystem,
  name and version of each inventoried package to `api.osv.dev`** and **each monitored domain to
  `crt.sh`**. No usage telemetry is sent.
- **A written threat model.** [`docs/threat-model.md`](https://docs.vulngraph.ai/threat-model/) sets out what it defends,
  the trust boundaries, and which controls are weak or off by default.
- **A supply chain you can check.** Pinned dependencies and actions, CodeQL, gitleaks, govulncheck on every change, a
  public OpenSSF Scorecard on `main`, and signed release images with provenance and an SBOM
  ([verify one](deploy/README.md#verifying-a-release-image)).
- **Report privately** through [GitHub security advisories](https://github.com/vulngraph/vulngraph/security/advisories/new)
  or [`SECURITY.md`](SECURITY.md). Weighing it up? [Evaluating Vulngraph](https://docs.vulngraph.ai/evaluating/) has a
  five-minute audit.

## Project status

Early and pre-1.0: APIs, the graph schema and config keys may change ([`CHANGELOG.md`](CHANGELOG.md)).
It has one maintainer and is built with AI coding assistance. The graph, checks, MCP tools and optional
model features ship today. Standard OAuth for MCP, agent-specific data scopes and the general continuous
agent runtime remain planned work; the [roadmap](ROADMAP.md) distinguishes them from implemented features.
Synthetic real-database benchmarks establish specific workload results, not cheaper hosting or faster
sync than other products, and not full-estate capacity for every deployment.
The quality of the LLM's proposals is measured only by two small golden sets (10 and 8 cases),
run by hand ([details](https://docs.vulngraph.ai/capabilities/#reasoning-and-governance)). Support is best effort
([`SUPPORT.md`](SUPPORT.md)). Known limitations that affect results are in
[`docs/known-limitations.md`](https://docs.vulngraph.ai/known-limitations/).

## Community and contributing

Contributions are welcome. [`CONTRIBUTING.md`](CONTRIBUTING.md) covers building from source, the tests and
the project's conventions. See also [`ROADMAP.md`](ROADMAP.md), [`GOVERNANCE.md`](GOVERNANCE.md), [`SUPPORT.md`](SUPPORT.md) and the
[code of conduct](CODE_OF_CONDUCT.md). Questions and ideas go to
[GitHub Discussions](https://github.com/vulngraph/vulngraph/discussions), and bugs to
[issues](https://github.com/vulngraph/vulngraph/issues). The architecture is in
[`docs/architecture.md`](https://docs.vulngraph.ai/architecture/).

## Acknowledgements

Vulngraph builds on ideas from projects whose maintainers did the hard work first:
[Cartography](https://github.com/cartography-cncf/cartography) for the inventory graph,
[Prowler](https://github.com/prowler-cloud/prowler) and
[ScoutSuite](https://github.com/nccgroup/ScoutSuite) for open source cloud posture checks (Prowler's
compliance mappings are one of the sources behind ours, see [NOTICE](NOTICE)), and
[Steampipe](https://github.com/turbot/steampipe) and [CloudQuery](https://github.com/cloudquery/cloudquery)
for querying cloud APIs as SQL. Vulngraph's code is its own; the inspiration is theirs.

## License and trademarks

Apache License 2.0 ([`LICENSE`](LICENSE)). Vulngraph is an independent project, not affiliated with or
endorsed by any vendor named here. AWS, Google Cloud, Azure, Oracle Cloud, Cloudflare, GitHub, Kubernetes, Okta, CIS
Benchmarks and other names are trademarks of their owners, used only to describe
integrations. Check IDs prefixed `CIS-` are Vulngraph's own labels, not official CIS
recommendation numbers. See [`NOTICE`](NOTICE).
