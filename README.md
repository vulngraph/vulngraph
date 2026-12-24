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

Vulngraph is a **self-hosted security graph for your cloud**: a map of how your servers,
accounts, permissions, code repositories and software connect, together with their security
findings and change history. It shows which problems an attacker could actually reach, so you fix
those first.

Built on ClickHouse, with graph traversal in memory. See [query measurements](https://docs.vulngraph.ai/performance/query-measurements/)
and the [sizing guide](https://docs.vulngraph.ai/performance/sizing/).

People work in the web UI and with read-only Cypher. **Agents get the same evidence over MCP.**
Connect Claude, Cursor, Codex or your own agent with OAuth or an API key, and limit each one to
some tools and some cloud accounts; the graph engine hides everything else, Cypher included. An
agent can investigate, propose a fix, ask another agent for a second opinion and work a queue your
team hands it. A person approves every fix before the agent carries it out; on AWS the executor's
session is limited to that action on that resource, for 15 minutes.

Product security teams trace software and repositories to exposed workloads. Cloud security teams
investigate posture, identities and access paths. Detection and response teams run scheduled
graph detections, investigate changes, and review proposed actions with evidence. The map stays
current through scheduled collection and event triggers from your providers, at a predictable
self-hosting cost.

**The map works without an LLM.** Inventory, graph queries, checks and deterministic scoring do not
incur inference charges. Hosted or local models are optional; external agents can use deterministic
tools without invoking a second model inside Vulngraph. See [inference cost controls](https://docs.vulngraph.ai/llm-providers/#controlling-inference-cost)
and [sizing evidence](https://docs.vulngraph.ai/performance/sizing/).

Evaluating an infrastructure graph such as Cartography or a commercial CNAPP? Start with
[what Vulngraph covers](https://docs.vulngraph.ai/capabilities/) and the [roadmap](ROADMAP.md).
Event-driven refresh covers GitHub webhooks, writes in an AWS account's CloudTrail history, EC2
security-group rule changes and signed change notifications from your cloud providers.

![On the bundled demo estate, a question typed in plain English becomes a Cypher query and a graph. Attack paths highlights the route from the internet through a web server and its role to an administrator role, with each step labelled. Opening the server shows its risk score and relationships, and the assistant then explains the risk and the confirmed path. The recording is sped up and the model's thinking time is cut](docs/images/hero-dark.gif)

- **See why a finding matters.** Rank findings using modeled exposure, exploitability and blast radius,
  then inspect the evidence and relationships behind the score.
- **Investigate across systems.** Which exposed workload can reach an administrator role? Where is a
  vulnerable package running, and which repository ships it? Follow those relationships in one graph.
- **Find any asset from what you hold.** One search takes a name, an ARN, an IP or a CIDR range, a DNS
  name, an image digest or a package version. Each row says what the asset is, where it runs, who owns
  it and why it is risky.
- **Give agents the context, not the keys.** An MCP endpoint with an estate overview, one-call
  investigations, read-only Cypher and finding lists. Agents connect with OAuth (you approve each one
  and choose its role) or an API key, never with your cloud credentials, and can be limited to some
  tools and accounts ([agent access](https://docs.vulngraph.ai/agent-access/)). Notes an agent leaves
  stay proposed until a person confirms them.
- **Let agents fix, with a person deciding.** An agent proposes a fix as the executor's own plan; a
  person approves, denies or asks for changes; other agents can review it. An approved fix runs once,
  on AWS with a session limited to that action on that resource. No fix runs without a
  person's approval, and every step is audited.
- **Put AI to work on the evidence.** Investigation chat and natural-language graph queries are built in;
  a question is answered in words from the rows it returned, and says what part of it the graph could not apply.
  Admins can verify uncertain evidence with audited, read-only cloud calls.
- **Inspect the evidence.** Coverage and observation times show what each finding is based on, and
  missing data is reported as unknown, never as clean: a blast radius no current correlation sweep
  stands behind is unmeasured rather than 0, an AWS role's blast radius is shown as "at least N",
  internet reach without a fresh exposure sweep is unknown rather than "contained", and a partial
  sync names what it did not read.
- **Choose where it runs.** Apache-2.0, self-hosted, with an embedded web UI and optional hosted or
  local models. [Outbound connections](https://docs.vulngraph.ai/configuration/#network-egress) are documented.

Connects to AWS, GCP, Azure, Oracle Cloud, Kubernetes, GitHub, Cloudflare, Okta and Google Workspace.
[See it in action](https://docs.vulngraph.ai/examples/), or [run the bundled demo](#quickstart) locally.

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
with no database, install the CLI with
`curl -fsSL https://github.com/vulngraph/vulngraph/releases/latest/download/install.sh | sh`, then run
`vulngraph scan demo` or `vulngraph scan aws --region eu-west-1` ([quick scan](https://docs.vulngraph.ai/quick-scan/)).

![`graph scan demo` runs from the Vulngraph image with networking disabled, against Acme, the fictional AWS account bundled as fixture data. The --severity high scan lists the three most serious findings in about half a second: an IAM user without MFA, an instance allowing IMDSv1, and a security group open to the internet on an admin port. A --format json | jq count then shows 36 assets, 21 findings and a complete, non-partial scan](docs/images/quick-scan-dark.gif)

Then connect an agent. With `MCP_OAUTH_ISSUER` set to the URL people reach Vulngraph at, a client needs only
the endpoint, and you approve it in the browser:

```sh
claude mcp add --transport http vulngraph https://vulngraph.example/api/mcp
```

Without it, mint an API key under Settings → API Keys and pass it as a bearer token. Settings → MCP has
ready-made configs for Claude Desktop and Cursor ([agent access](https://docs.vulngraph.ai/agent-access/)).

![Claude Code, connected to Vulngraph over MCP, is asked in plain language where to fix the public acme-public-reports bucket, in an AWS account emulated by LocalStack. It looks the bucket up in Vulngraph and answers in four lines: no repo declares the bucket, the estate rule (fix by PR) does not apply, so a ground rule declared for this demo does (fix click-ops resources through a Vulngraph proposal that a second admin approves, then import them into Terraform), and it names the S3 runbook. The asset page in Vulngraph then shows the critical finding, S3 bucket is publicly readable. Sped up; the model's thinking time is cut](docs/images/mcp-where-to-fix-dark.gif)

![Claude Code proposes a fix through Vulngraph, and nothing changes yet. On the Decisions page the proposal reads Block all public access on bucket acme-public-reports, with its exact plan, the connector and the proposing agent, and Sam, a second admin, clicks Approve. The agent runs the approved proposal, which assumes a dedicated execution role with a per-action session policy in an AWS account emulated by LocalStack (LocalStack does not enforce IAM policies, so this shows the call path, not the scoping). The AWS CLI shows all four Block Public Access settings on, and after a sync from the Connectors page the critical finding is gone from the asset page. The ground rule that sends click-ops fixes through a second admin was declared for this demo. Sped up; the model's thinking time is cut](docs/images/mcp-approve-and-fix-dark.gif)

Teams can also declare what no sync can observe: which repo deploys an account, the runbook, the tracker and
ground rules such as "never fix in the console". Agents get them on the resources they read, marked
`answer` only while the evidence still agrees ([notes and knowledge](https://docs.vulngraph.ai/notes/)).

## What it covers

| | |
|---|---|
| **Sources** | AWS, GCP, Azure, GitHub and Kubernetes, plus Okta and Google Workspace identity, and Oracle Cloud (object storage, compute, Kubernetes Engine, volumes, networking, Vault, IAM) and Cloudflare (DNS records, Access applications and policies, Tunnels). |
| **Posture and identity** | About 950 checks across AWS, GCP, Azure, Oracle Cloud, Cloudflare, Kubernetes and GitHub, with control-by-control mapping to CIS Benchmarks and AWS FSBP ([posture check coverage](https://docs.vulngraph.ai/cspm-coverage/)), and 66 privilege-escalation techniques across AWS, GCP and Azure. The Posture page leads with the failing controls, the resources each fails on and the fix; controls for clouds you have not connected are out of scope, an admin can mark a resource intended for one check with a reason and an expiry, and PCI-DSS and HIPAA are reported only when you opt in ([Posture](https://docs.vulngraph.ai/capabilities/#posture-checks-and-ciem)). |
| **Infrastructure as code** | Terraform, Kubernetes manifests and Dockerfiles in connected repositories, judged by the same posture checks as the deployed resource (hundreds of checks settle a Terraform declaration), plus a CI endpoint for Terraform plans ([IaC](https://docs.vulngraph.ai/capabilities/#iac), [plans in CI](https://docs.vulngraph.ai/iac-plan/)). |
| **Vulnerabilities** | Package CVEs from VM inventories, SBOMs and container images (including registry images no workload runs yet in ECR, Artifact Registry and Azure Container Registry), matched against OSV, CISA KEV and EPSS. A KEV CVE the distribution rates unimportant or negligible for the source package is held below the page band, and its reason names the package. Opt-in scans of images and VM disks also look for credentials, known malware and your own file rules. |
| **Runtime context** | Events from the Falco, Tetragon, Sysdig Secure or GuardDuty sensors you already run, attached to the workload they happened on, with container drift and the image findings and exposure of what they hit, shown on the asset page and given to the assistant and MCP. GuardDuty, GCP SCC and Defender for Cloud detections are imported as findings. A person can mark a rule as expected, and critical events can raise alert-only findings if you opt in. ([How](https://docs.vulngraph.ai/runtime-events/).) |
| **Prioritisation** | A 0-100 score from blast radius, exploitability and graph context, with a "safe to fix" class and an evidence-backed must-fix class (`must_fix`, `elevated`, `unproven`, `contained`, `controlled`, `routine`): `must_fix` needs an internet-reachable, exploitable path with a real blast radius, an observed active compromise, or a credential leaked in a public repository that is not known to be revoked, and `contained` needs positive evidence of no internet reach (for a vulnerable package, also proof of every place it runs) ([prioritisation](https://docs.vulngraph.ai/capabilities/#prioritisation)). Findings opens on three tabs: **Urgent** (the `must_fix` class), **Quick wins** (low-risk fixes with evidence they are not internet-facing or production) and **All**. An asset's risk is the worst score of its open findings. |
| **Agents** | An MCP endpoint with the estate overview, investigations, read-only Cypher and findings. Clients connect with OAuth or API keys, can be limited to some tools and cloud accounts, propose fixes a person approves, carry them out once (on AWS in a session limited to that action and resource), load investigation skills an admin installed ([skills](https://docs.vulngraph.ai/skills/)), and work a queue your team hands them ([agent access](https://docs.vulngraph.ai/agent-access/)). |
| **Operations** | Scheduled Cypher detections, Slack and webhook alerts, and an audit trail. |
| **Freshness** | Re-sync every 2 hours by default (quiet connectors back off, up to 12 hours); AWS accounts with CloudTrail writes since their last read, GitHub webhooks, [signed change notifications](https://docs.vulngraph.ai/connector-change-events/) and API calls enqueue earlier syncs, and EC2 security-group rule changes can refresh one group from a queue. A large AWS account or GitHub installation that does not fit one sync's time budget is read least recently read first, so it is covered in full over successive syncs (a GitHub repository whose default branch has not moved is served from its last read at no rate-limit cost), and each connector's health (`ok`, `in_progress`, `partial`, `stale`, `pending`, `error`) says which syncs left scopes unread: `in_progress` (amber) when only a budget or an unreachable region cut the sync short and every skipped part was read in full within 24 hours, `partial` (red) for anything else. ([How](https://docs.vulngraph.ai/getting-started/#5-keep-the-data-fresh).) |

Each, with its limits, is in [`docs/capabilities.md`](https://docs.vulngraph.ai/capabilities/).

## What it is not

- **Not an agent on your hosts.** It reads cloud APIs. It does not watch syscalls or protect a running
  workload, and it reads VM disks only where you opt in. If you already run Falco, Tetragon, Sysdig
  Secure or GuardDuty Runtime Monitoring, it can [show their events](https://docs.vulngraph.ai/runtime-events/)
  on the workloads in the graph.
- **Not a SIEM or an event pipeline.** It tracks inventory, configuration and exposure.
- **Not an auto-remediator.** It proposes fixes and never remediates on its own: only read-only `observe` actions
  run without a person, and every state-changing action waits for a person's approval
  ([ADR 087](docs/adr/087-no-autonomous-remediation.md)). A few writes need no per-action
  approval: opt-in disk scanning creates and deletes tagged snapshots (and on Azure grants and revokes a
  short read SAS on each snapshot), and the security-group queue reader deletes the messages it has read ([threat model](https://docs.vulngraph.ai/threat-model/)).
- **Not a replacement for your other controls.** It complements them.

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
- **A written threat model.** [`docs/threat-model.md`](https://docs.vulngraph.ai/threat-model/) sets out what it defends
  and the trust boundaries.
- **A supply chain you can check.** Pinned dependencies and actions, CodeQL, gitleaks, govulncheck on every change, a
  public OpenSSF Scorecard on `main`, and signed release images with provenance and an SBOM
  ([verify one](deploy/README.md#verifying-a-release-image)).
- **Report privately** through [GitHub security advisories](https://github.com/vulngraph/vulngraph/security/advisories/new)
  or [`SECURITY.md`](SECURITY.md). Weighing it up? [Evaluating Vulngraph](https://docs.vulngraph.ai/evaluating/) has a
  five-minute audit.

## Project status

Pre-1.0: APIs, the graph schema and config keys may change ([`CHANGELOG.md`](CHANGELOG.md)).
The graph, checks, MCP tools and optional model features ship today, and the [roadmap](ROADMAP.md)
shows what is next. For help, see [`SUPPORT.md`](SUPPORT.md).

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
