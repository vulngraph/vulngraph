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

A self-hosted security graph of how your servers, accounts, permissions, repositories and software
connect, with their findings and change history. It shows which problems an attacker could actually
reach, so you fix those first.

![Demo estate: a plain-English question becomes a Cypher query, a summary and a graph; Attack paths traces the internet to a web server to its role; the assistant explains the path on to an administrator role. Sped up](docs/images/hero-dark.gif)

- **Fix what is reachable.** Findings ranked by modeled exposure, exploitability and blast radius, with the evidence behind each score.
- **Investigate across systems.** Which exposed workload reaches an admin role? Where does a vulnerable package run, and which repo ships it?
- **Find any asset from what you hold:** name, ARN, IP or CIDR, DNS name, image digest or package version. Each row says what it is, where it runs, who owns it and why it is risky.
- **Unknown is never clean.** Coverage and observation times back every finding. Without a current correlation sweep a blast radius is unmeasured, not 0; an AWS role's is "at least N"; internet reach without a fresh exposure sweep is unknown, not "contained"; a partial sync names what it did not read.
- **Agents get the context, not the keys:** the same evidence over MCP ([below](#connect-an-agent)).
- **AI on the evidence.** Built-in investigation chat and natural-language graph queries answer from the rows returned and say what the graph could not apply. Admins can verify uncertain evidence with audited, read-only cloud calls.
- **Works without an LLM.** Inventory, queries, checks and deterministic scoring incur no inference charges; hosted or local models are optional ([cost controls](https://docs.vulngraph.ai/llm-providers/#controlling-inference-cost)).
- **For each team.** People use the web UI and read-only Cypher. Product security traces software and repos to exposed workloads; cloud security, posture, identities and access paths; detection and response runs scheduled graph detections, investigates changes and reviews proposed actions with evidence.
- **Yours to run.** Apache-2.0, self-hosted, embedded web UI. ClickHouse with in-memory graph traversal, at a predictable self-hosting cost ([query measurements](https://docs.vulngraph.ai/performance/query-measurements/), [sizing](https://docs.vulngraph.ai/performance/sizing/)).

Connects to AWS, GCP, Azure, Oracle Cloud, Kubernetes, GitHub, Cloudflare, Okta and Google Workspace,
kept current by scheduled collection and provider event triggers. [See it in action](https://docs.vulngraph.ai/examples/).

## Quickstart

Docker with Compose v2.24+ and about 6 GB of memory. AMD64 and ARM64 share one release image tag;
Compose builds natively on either ([CPU architectures](deploy/README.md#cpu-architectures)).

```sh
git clone https://github.com/vulngraph/vulngraph
cd vulngraph/deploy/docker-compose
docker compose up -d
docker compose exec serve /graph user create --email you@example.com --role admin
```

Open http://localhost:8080, sign in with the printed password, and add the bundled **demo** connector to
explore a fictional AWS account in a few minutes. Every step, including your own cloud, an LLM and production:
[getting started](https://docs.vulngraph.ai/getting-started/), [sizing and measured limits](https://docs.vulngraph.ai/performance/sizing/),
[pipeline benchmarks](https://docs.vulngraph.ai/pipeline-benchmarks/).

**Quick scan, no database.** Check one account from the CLI with `vulngraph scan demo` or
`vulngraph scan aws --region eu-west-1` ([quick scan](https://docs.vulngraph.ai/quick-scan/)):

```sh
curl -fsSL https://github.com/vulngraph/vulngraph/releases/latest/download/install.sh | sh
```

![scan demo runs in the Vulngraph container image with networking disabled, on the bundled fictional Acme AWS account: the three most serious findings in about half a second, then a JSON count of 36 assets, 21 findings and a complete scan](docs/images/quick-scan-dark.gif)

## Connect an agent

Claude, Cursor, Codex or your own agent connect over MCP with OAuth or an API key, never your cloud
credentials. Set `MCP_OAUTH_ISSUER` to the URL people reach Vulngraph at, and a client needs only the
endpoint; you approve it in the browser and choose its role:

```sh
claude mcp add --transport http vulngraph https://vulngraph.example/api/mcp
```

Otherwise mint a key under Settings → API Keys and pass it as a bearer token. Settings → MCP has configs
for Claude Desktop and Cursor ([agent access](https://docs.vulngraph.ai/agent-access/)).

- **Tools:** estate overview, one-call investigations, read-only Cypher, finding lists and admin-installed investigation [skills](https://docs.vulngraph.ai/skills/). Deterministic tools need no second model inside Vulngraph.
- **Scoped:** limit each agent to some tools and cloud accounts; the graph engine hides the rest, Cypher included.
- **Teamwork:** agents investigate, ask another agent for a second opinion and work a queue your team hands them. Their notes stay proposed until a person confirms them.
- **A person decides every fix.** The agent proposes the executor's own plan; a person approves, denies or asks for changes; other agents can review. An approved fix runs once, on AWS in a session limited to that action on that resource for 15 minutes. Every step is audited.
- **What no sync sees:** declare the repo that deploys an account, the runbook, the tracker and ground rules ("never fix in the console"). Agents get them on the resources they read, marked `answer` only while evidence still agrees ([notes](https://docs.vulngraph.ai/notes/)).

![Claude Code asks Vulngraph where to fix a public S3 bucket in a LocalStack-emulated AWS account: no repo declares it, so a ground rule declared for this demo sends the fix through a second admin's approval, and it names the S3 runbook. Sped up](docs/images/mcp-where-to-fix-dark.gif)

![On the Decisions page Sam, a second admin, approves the agent's proposal to block public access on the bucket; the agent runs it through a per-action execution role (LocalStack does not enforce IAM, so this shows the call path, not the scoping) and after a sync the finding is gone. Sped up](docs/images/mcp-approve-and-fix-dark.gif)

## What it covers

| Area | Coverage |
|---|---|
| **Sources** | AWS, GCP, Azure, GitHub, Kubernetes; Okta and Google Workspace identity; Oracle Cloud (object storage, compute, Kubernetes Engine, volumes, networking, Vault, IAM); Cloudflare (DNS records, Access apps and policies, Tunnels). [Per source](https://docs.vulngraph.ai/connecting/) |
| **Posture** | About 950 checks across AWS, GCP, Azure, Oracle Cloud, Cloudflare, Kubernetes and GitHub, mapped control by control to CIS Benchmarks and AWS FSBP. [Coverage](https://docs.vulngraph.ai/cspm-coverage/) |
| **Posture page** | Failing controls first, with resources and fix. Unconnected clouds out of scope; per-resource exceptions with reason and expiry; PCI-DSS and HIPAA opt-in. [Posture](https://docs.vulngraph.ai/capabilities/#posture-checks-and-ciem) |
| **Identity** | 66 privilege-escalation techniques across AWS, GCP and Azure. [CIEM](https://docs.vulngraph.ai/capabilities/#posture-checks-and-ciem) |
| **IaC** | Terraform, Kubernetes manifests and Dockerfiles judged by the deployed resource's checks (hundreds settle a Terraform declaration); a CI endpoint for plans. [IaC](https://docs.vulngraph.ai/capabilities/#iac) · [CI](https://docs.vulngraph.ai/iac-plan/) |
| **Vulnerabilities** | CVEs from VM inventories, SBOMs, images and unrun registry images (ECR, Artifact Registry, ACR) via OSV, CISA KEV and EPSS. [Vulns](https://docs.vulngraph.ai/capabilities/#vulnerabilities-and-supply-chain) |
| **KEV noise** | A KEV CVE the distribution rates unimportant or negligible for the source package is held below the page band; its reason names the package. [Why](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Disk scans** | Opt-in image and VM disk scans for credentials, known malware and your file rules. [Disk scanning](https://docs.vulngraph.ai/capabilities/#vm-disk-scanning) |
| **Runtime** | Events from your Falco, Tetragon, Sysdig Secure or GuardDuty sensors on the workload hit, with drift, image findings and exposure, on the asset page and to the assistant and MCP. [Runtime](https://docs.vulngraph.ai/runtime-events/) |
| **Detections** | GuardDuty, GCP SCC and Defender for Cloud findings imported. Mark rules expected; opt-in alert-only findings for critical events. [Runtime](https://docs.vulngraph.ai/runtime-events/) |
| **Prioritisation** | 0-100 from blast radius, exploitability and graph context; a "safe to fix" class; evidence-backed classes `must_fix`, `elevated`, `contained`, `controlled`, `routine`. Asset risk = worst open finding. [Scoring](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Class evidence** | `must_fix`: an internet-reachable exploitable path with real blast radius, an observed active compromise, or a public-repo credential leak not known revoked. `contained`: positive evidence of no internet reach (for a vulnerable package, also of every place it runs). [Classes](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Findings** | Tabs: **Urgent** (`must_fix`), **Quick wins** (low-risk fixes, evidenced not internet-facing or production), **All**. [Findings](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Operations** | Scheduled Cypher detections, Slack and webhook alerts, an audit trail. [Detections](https://docs.vulngraph.ai/capabilities/#detections-alerting-mcp) |
| **Freshness** | Re-sync every 2 hours by default (quiet connectors back off, up to 12 hours). AWS CloudTrail writes since the last read, GitHub webhooks, [signed notifications](https://docs.vulngraph.ai/connector-change-events/) and API calls enqueue earlier syncs; EC2 security-group changes can refresh one group from a queue. [Freshness](https://docs.vulngraph.ai/getting-started/#5-keep-the-data-fresh) |
| **Large estates** | AWS accounts or GitHub installations too big for one sync's budget are read least recently read first, covered in full over successive syncs; an unmoved default branch is served from its last read at no rate-limit cost. [Coverage](https://docs.vulngraph.ai/capabilities/#sync-coverage-and-connector-health) |
| **Health** | `ok`, `in_progress`, `partial`, `stale`, `pending` or `error` names unread scopes: amber `in_progress` only if a budget or unreachable region cut a sync short and every skipped part was read in full within 24 hours, else red `partial`. [Health](https://docs.vulngraph.ai/capabilities/#sync-coverage-and-connector-health) |

Comparing with Cartography or a commercial CNAPP? See [capabilities](https://docs.vulngraph.ai/capabilities/) (with limits) and the [roadmap](ROADMAP.md).

## What it is not

- **Not a host agent.** It reads cloud APIs. It does not watch syscalls or protect a running workload, and reads VM disks only where you opt in. It can [show events](https://docs.vulngraph.ai/runtime-events/) from the Falco, Tetragon, Sysdig Secure or GuardDuty Runtime Monitoring you already run.
- **Not a SIEM or event pipeline.** It tracks inventory, configuration and exposure.
- **Not an auto-remediator.** It proposes fixes and never remediates on its own: only read-only `observe` actions run without a person, and every state-changing action waits for approval ([ADR 087](docs/adr/087-no-autonomous-remediation.md)). Writes without per-action approval: opt-in disk scanning creates and deletes tagged snapshots (on Azure, also grants and revokes a short read SAS on each), and the security-group queue reader deletes messages it read ([threat model](https://docs.vulngraph.ai/threat-model/)).
- **Not a replacement for your other controls.** It complements them.

## Security

It holds read access to your cloud, so it is built to be safe to run.

- **Read-only by default.** Collectors use the read-only grants in [`docs/iam/`](docs/iam). Live cloud reads and state-changing actions are admin-gated; only a person's approval runs a fix.
- **Credential isolation.** Connector secrets are encrypted at rest; the Helm chart runs opt-in disk reads in a pod with no application encryption key, LLM key or ambient cloud identity ([details](https://docs.vulngraph.ai/security-hardening/#credential-isolation)).
- **Transparent egress.** All outbound calls are [listed](https://docs.vulngraph.ai/configuration/#network-egress). By default the worker sends **each inventoried package's ecosystem, name and version to `api.osv.dev`** and **each monitored domain to `crt.sh`**. No usage telemetry.
- **A [threat model](https://docs.vulngraph.ai/threat-model/)** of what it defends and its trust boundaries.
- **Checkable supply chain.** Pinned dependencies and actions; CodeQL, gitleaks and govulncheck on every change; a public OpenSSF Scorecard on `main`; signed release images with provenance and an SBOM ([verify](deploy/README.md#verifying-a-release-image)).
- **Report privately** via [security advisories](https://github.com/vulngraph/vulngraph/security/advisories/new) or [`SECURITY.md`](SECURITY.md). [Evaluating it](https://docs.vulngraph.ai/evaluating/) has a five-minute audit.

## Status

Pre-1.0: APIs, the graph schema and config keys may change ([`CHANGELOG.md`](CHANGELOG.md)). The graph,
checks, MCP tools and optional model features ship today; the [roadmap](ROADMAP.md) shows what is next.

## Community

Contributions welcome: [`CONTRIBUTING.md`](CONTRIBUTING.md) (building from source, tests, conventions) and the
[architecture](https://docs.vulngraph.ai/architecture/). Questions and ideas in
[Discussions](https://github.com/vulngraph/vulngraph/discussions), bugs in [issues](https://github.com/vulngraph/vulngraph/issues),
help in [`SUPPORT.md`](SUPPORT.md). See also [`GOVERNANCE.md`](GOVERNANCE.md) and the [code of conduct](CODE_OF_CONDUCT.md).

## Acknowledgements

Vulngraph builds on ideas from projects whose maintainers did the hard work first:
[Cartography](https://github.com/cartography-cncf/cartography) for the inventory graph,
[Prowler](https://github.com/prowler-cloud/prowler) and [ScoutSuite](https://github.com/nccgroup/ScoutSuite)
for open source cloud posture checks (Prowler's compliance mappings are one of the sources behind ours,
see [NOTICE](NOTICE)), and [Steampipe](https://github.com/turbot/steampipe) and
[CloudQuery](https://github.com/cloudquery/cloudquery) for querying cloud APIs as SQL. Vulngraph's code
is its own; the inspiration is theirs.

## License and trademarks

Apache License 2.0 ([`LICENSE`](LICENSE)). Vulngraph is an independent project, not affiliated with or
endorsed by any vendor named here. AWS, Google Cloud, Azure, Oracle Cloud, Cloudflare, GitHub, Kubernetes,
Okta, CIS Benchmarks and other names are trademarks of their owners, used only to describe integrations.
Check IDs prefixed `CIS-` are Vulngraph's own labels, not official CIS recommendation numbers. See [`NOTICE`](NOTICE).
