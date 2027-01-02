<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img alt="Vulngraph" src="docs/images/logo-light.svg" width="420">
</picture>

**A self-hosted security graph for cloud, code and identities.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0f766e?style=flat-square)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/vulngraph/vulngraph?style=flat-square&color=0f766e)](https://github.com/vulngraph/vulngraph/releases)
[![Go version](https://img.shields.io/github/go-mod/go-version/vulngraph/vulngraph?style=flat-square&color=0f766e)](go.mod)
[![CI](https://img.shields.io/github/actions/workflow/status/vulngraph/vulngraph/ci.yaml?branch=main&style=flat-square&label=CI)](https://github.com/vulngraph/vulngraph/actions/workflows/ci.yaml)
[![Docs](https://img.shields.io/badge/docs-docs.vulngraph.ai-0f766e?style=flat-square)](https://docs.vulngraph.ai/)

[Website](https://vulngraph.ai/) · [Documentation](https://docs.vulngraph.ai/) · [Quickstart](#quickstart) · [Architecture](https://docs.vulngraph.ai/architecture/) · [Examples](https://docs.vulngraph.ai/examples/) · [Roadmap](ROADMAP.md) · [Security](#security)

</div>

Vulngraph connects cloud inventory, identities, repositories, workloads and findings in a graph. Investigate an exposed workload, trace an image back to its repository, or follow a modeled identity path in the web UI, read-only Cypher or MCP.

![Demo investigation tracing repositories to workloads and an internet exposure path](docs/images/hero-dark.gif)

## Why Vulngraph

- **One graph across sources.** Relate configuration, identities, code, packages and deployed workloads; inspect the evidence behind a path or score.
- **Unknown is not clean.** Partial collection, missing coverage and unmeasured reachability remain visible rather than becoming zeroes or passing checks.
- **No LLM required.** Inventory, posture checks, graph queries and deterministic scoring work without a model. Chat and natural-language queries are optional.
- **A person approves fixes.** Agents can propose changes; state-changing remediation requires explicit human approval.
- **MCP for agents.** Scoped tools expose security context, bounded paths, assertions and coverage without giving agents cloud credentials.

## Quickstart

Docker with Compose v2.24+ runs the bundled demo on AMD64 or ARM64:

```sh
git clone https://github.com/vulngraph/vulngraph
cd vulngraph/deploy/docker-compose
docker compose up -d
docker compose exec serve /graph user create --email you@example.com --role admin
```

Open http://localhost:8080, sign in with the printed password, and add the **demo** connector. See [getting started](https://docs.vulngraph.ai/getting-started/) for connecting your own environment.

### Quick scan without a database

```sh
curl -fsSL https://github.com/vulngraph/vulngraph/releases/latest/download/install.sh | sh
vulngraph scan demo
```

![Quick scan of the demo account](docs/images/quick-scan-dark.gif)

[Quick scan](https://docs.vulngraph.ai/quick-scan/) · [Helm and ECS Fargate](https://docs.vulngraph.ai/deployment-options/) · [Self-hosting](https://docs.vulngraph.ai/self-hosting/)

## Connect an AI agent (MCP)

Connect Claude, Cursor, Codex or another MCP client using OAuth or a scoped API key. With `MCP_OAUTH_ISSUER` configured, a person approves the client in a browser:

```sh
claude mcp add --transport http vulngraph https://vulngraph.example/api/mcp
```

For API keys, use **Settings → Access → API Keys**. **Settings → MCP** provides client configuration examples. [Agent access](https://docs.vulngraph.ai/agent-access/) covers roles, account restrictions and OAuth setup.

Choose a tool profile with `?profile=full`, `?profile=context` or `?profile=triage`. Profiles narrow the available tools; credentials and account limits still apply. The five [security context primitives](https://docs.vulngraph.ai/context-primitives-spec/) are:

| Tool | Returns |
|---|---|
| `get_context_bundle` | Scoped identity, exposure, data, risk, intent and coverage |
| `trace_paths` | Bounded paths and their coverage limits |
| `check_assertions` | Deterministic pass, fail or unknown assertions |
| `diff_scope` | Recent scoped inventory changes |
| `get_context_coverage` | Measured sources and coverage gaps |

<details>
<summary>Proposals, team knowledge and correctness</summary>

Agents can propose fixes and request another agent's review. A person approves, denies or requests changes; approved AWS fixes run through the executor with a session scoped to the action and resource. Agents can also propose knowledge, which remains a lead until a person confirms it. `report_incorrect` records a wrong answer for review and a confirmed report can become a repeatedly checked truth case. [Proposals](https://docs.vulngraph.ai/agent-access/#proposals-and-the-agent-queue) · [Notes](https://docs.vulngraph.ai/notes/) · [Correctness](https://docs.vulngraph.ai/correctness/)

</details>

![An agent investigates where to fix a demo finding](docs/images/mcp-where-to-fix-dark.gif)

![A person approves a demo fix](docs/images/mcp-approve-and-fix-dark.gif)

## What it covers

| Area | Coverage |
|---|---|
| **Sources** | AWS, GCP, Azure, Oracle Cloud, Kubernetes, GitHub, Cloudflare, Okta and Google Workspace. Opt-in `discover_eks` reconciles remote EKS connectors. |
| **Posture and identity** | About 950 checks and 68 CIEM escalation techniques; GitHub OIDC trust checks and graph-aware CI-to-cloud workflow scoring. |
| **Supply chain** | IaC, SBOMs, VM packages and container images; OSV source-commit matching, CVSS v4.0, KEV and EPSS. |
| **Triage and chat** | Finding Action Plan, risk-ranked Approval Queue, optional AI Chat with a live tool trail and human-confirmed disposition drafts; `⌘K` and `j`/`k` navigation. |
| **Runtime and cost** | Existing runtime sensor events attached to workloads; AWS spend, estimated idle-resource opportunities and spend anomalies. |
| **Operations** | Scheduled detections, alerts, audit trail, connector health and freshness; ClickHouse LZ4 and bounded read caching. |

<details>
<summary>Coverage by area and limitations</summary>

| Area | Details |
|---|---|
| **Connectors** | Kubernetes runs inside a cluster or remotely against EKS. Opt-in EKS discovery requires cluster access and network reachability; incomplete listings do not disable children. [Connecting](https://docs.vulngraph.ai/connecting/) |
| **Posture** | Controls mapped to CIS Benchmarks and AWS FSBP; unread settings are not passes. [Coverage](https://docs.vulngraph.ai/cspm-coverage/) |
| **GitHub** | Workflow lint, repository settings, App-token scope and AWS GitHub OIDC trust. Scoring considers public visibility, forks and privileged targets. [GitHub investigation](https://docs.vulngraph.ai/guides/github-access/) |
| **IaC** | Terraform, Kubernetes manifests and Dockerfiles in connected repositories; Terraform plans can also be submitted in CI. [IaC](https://docs.vulngraph.ai/capabilities/#iac) · [Plans in CI](https://docs.vulngraph.ai/iac-plan/) |
| **Images** | OS and language packages plus source commits from OCI manifest/index revisions or full commit tags. Image-commit findings belong to the image, and extracted inventories are cached only when complete. [Supply chain](https://docs.vulngraph.ai/capabilities/#vulnerabilities-and-supply-chain) |
| **Disk & content scanning** | Opt-in VM disk scans and opt-in image content scans inspect packages, credentials, known malware and custom file rules (image package scanning is on by default). [Disk scanning](https://docs.vulngraph.ai/capabilities/#vm-disk-scanning) |
| **Prioritisation** | Scores and classes include modeled exposure, exploitability and blast radius; unknown or lower-bound evidence remains marked. [Prioritisation](https://docs.vulngraph.ai/capabilities/#prioritisation) |
| **Runtime** | Falco, Tetragon, Sysdig Secure and GuardDuty events are sampled context, not runtime scoring. [Runtime events](https://docs.vulngraph.ai/runtime-events/) |
| **Cost** | AWS billed spend, estimated idle-resource savings and security spend anomalies. Missing billing data is not $0. [Cost](https://docs.vulngraph.ai/capabilities/#the-cost-page) |
| **Freshness** | Scheduled syncs, GitHub webhooks, signed change notifications and an AWS security-group queue; partial syncs name unread scopes. [Connector health](https://docs.vulngraph.ai/capabilities/#sync-coverage-and-connector-health) |

</details>

## Architecture at a glance

```text
Cloud, code & identity APIs
           │
           ▼
  Vulngraph Go binary
  ┌─────────────────────────────────────────┐
  │ worker pools: sync, enrich, respond     │
  │ engine lane: in-memory graph projection │
  │ serve: REST, MCP and embedded React UI  │
  └─────────────────────────────────────────┘
           │               │
           ▼               ▼
       ClickHouse       Postgres
 inventory, graph, audit   jobs and config
```

The engine is a worker lane; it and the other worker pools can run together or separately. ClickHouse is the graph's source of truth; the in-memory engine is a projection. [Architecture](https://docs.vulngraph.ai/architecture/) · [Scaling](https://docs.vulngraph.ai/architecture-scaling/)

## What it is not

- A host agent or runtime sensor: it reads cloud APIs and optional disk snapshots; existing sensors can send it events.
- A SIEM or packet trace: paths model collected configuration and have coverage limits.
- An autonomous remediator: state-changing fixes require a person's approval. Opt-in snapshot scanning and queue consumption have separately documented writes.

## Security

- **Read-only by default:** connector grants are documented in [`docs/iam/`](docs/iam); live reads and fixes are gated.
- **Credential isolation:** connector secrets are encrypted at rest; the Helm disk-reader pod has no application encryption key, LLM key or ambient cloud identity. [Details](https://docs.vulngraph.ai/security-hardening/#credential-isolation)
- **Transparent egress:** [network destinations](https://docs.vulngraph.ai/configuration/#network-egress) include OSV package lookups and `crt.sh` domain monitoring by default. No usage telemetry is sent.
- **Threat model and supply chain:** read the [threat model](https://docs.vulngraph.ai/threat-model/) and [verify signed release images](deploy/README.md#verifying-a-release-image), provenance and SBOMs.
- **Report privately:** use [GitHub security advisories](https://github.com/vulngraph/vulngraph/security/advisories/new) or [`SECURITY.md`](SECURITY.md).

## Status and community

Pre-1.0: APIs, graph schema and configuration may change. See the [changelog](CHANGELOG.md), [roadmap](ROADMAP.md) and [known limitations](https://docs.vulngraph.ai/known-limitations/). Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md), ask in [Discussions](https://github.com/vulngraph/vulngraph/discussions), or report bugs in [Issues](https://github.com/vulngraph/vulngraph/issues). See also [SUPPORT.md](SUPPORT.md), [GOVERNANCE.md](GOVERNANCE.md) and the [code of conduct](CODE_OF_CONDUCT.md).

<details>
<summary>Acknowledgements</summary>

Vulngraph builds on ideas from [Cartography](https://github.com/cartography-cncf/cartography), [Prowler](https://github.com/prowler-cloud/prowler), [ScoutSuite](https://github.com/nccgroup/ScoutSuite), [Steampipe](https://github.com/turbot/steampipe) and [CloudQuery](https://github.com/cloudquery/cloudquery). Prowler compliance mappings are one of the sources behind ours; see [NOTICE](NOTICE).

</details>

## License and trademarks

[Apache License 2.0](LICENSE). Vulngraph is independent of the vendors named here; their names are trademarks of their owners and identify integrations. `CIS-` check IDs are Vulngraph labels, not official CIS recommendation numbers. See [NOTICE](NOTICE).
