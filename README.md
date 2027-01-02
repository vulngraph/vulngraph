<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img alt="Vulngraph" src="docs/images/logo-light.svg" width="420">
</picture>

**A self-hosted security graph, estate memory and live verification for coding agents.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0f766e?style=flat-square)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/vulngraph/vulngraph?style=flat-square&color=0f766e)](https://github.com/vulngraph/vulngraph/releases)
[![Go version](https://img.shields.io/github/go-mod/go-version/vulngraph/vulngraph?style=flat-square&color=0f766e)](go.mod)
[![Docs](https://img.shields.io/badge/docs-docs.vulngraph.ai-0f766e?style=flat-square)](https://docs.vulngraph.ai/)

[Website](https://vulngraph.ai/) · [Documentation](https://docs.vulngraph.ai/) · [Quickstart](#quickstart) · [Architecture](https://docs.vulngraph.ai/architecture/) · [Examples](https://docs.vulngraph.ai/examples/) · [Roadmap](ROADMAP.md) · [Security](#security)

</div>

Vulngraph connects cloud inventory, identities, repositories, workloads and findings in a graph. Coding agents can write Terraform and open pull requests, but they may not know which repo deploys a resource, whether it is exposed, what your environments and rules mean, or whether a merged change fixed it live. Vulngraph gives them that context over MCP, with evidence and coverage limits.

![Demo investigation tracing repositories to workloads and an internet exposure path](docs/images/hero-dark.gif)

## Why Vulngraph

- **One graph across sources.** Relate configuration, identities, code, packages and deployed workloads; inspect the evidence behind a path or score.
- **Unknown is not clean.** Partial collection, missing coverage and unmeasured reachability remain visible rather than becoming zeroes or passing checks.
- **No LLM required.** Inventory, posture checks, graph queries and deterministic scoring work without a model. Chat and natural-language queries are optional.
- **Read-only by default.** Your own agent opens an IaC pull request under your review rules; Vulngraph tracks it and checks the live resource after deployment.

## How agents use it

| | Your agent asks | Tools | What comes back |
|---|---|---|---|
| **Observe** | What is this, and what reaches it? | `get_context_bundle` `trace_paths` `diff_scope` `get_context_coverage` `list_findings` | Evidence, plus what was not measured |
| **Remember** | Can I record what I learned? | `propose_knowledge` † | A lead, until a person confirms it |
| **Evaluate** | Does this hold, and where is the fix? | `check_assertions` `plan_code_fix` | Pass, fail or unknown; a repo and path, or `missing_context` |
| **Verify** | Did the merged PR change the live resource? | `link_pull_request` † | "Resolved after PR #N merged" or "merged, resource unchanged" |

† Needs an admin credential. `?profile=developer` covers findings, `get_context_bundle` and code fixes;
use `context` or `triage` for `trace_paths`, `check_assertions`, `diff_scope` and `get_context_coverage`.

Vulngraph holds the facts, memory and rules. Your agent does the reasoning, edits
the code and opens the pull request with its own access.

## Quickstart

### Quick scan: no database

Install the CLI and scan the bundled demo or an AWS account using your environment credentials. This one-off scan stores nothing:

```sh
curl -fsSL https://github.com/vulngraph/vulngraph/releases/latest/download/install.sh | sh
vulngraph scan demo
# or: vulngraph scan aws
```

![Quick scan of the demo account](docs/images/quick-scan-dark.gif)

### Docker Compose: the graph and UI

Docker with Compose v2.24+ runs the bundled demo on AMD64 or ARM64:

```sh
git clone https://github.com/vulngraph/vulngraph
cd vulngraph/deploy/docker-compose
docker compose up -d
docker compose exec serve /graph user create --email you@example.com --role admin
```

Open http://localhost:8080, sign in with the printed password, and add the **demo** connector. See [getting started](https://docs.vulngraph.ai/getting-started/) for connecting your own environment.

[Quick scan](https://docs.vulngraph.ai/quick-scan/) · [Helm and ECS Fargate](https://docs.vulngraph.ai/deployment-options/) · [Self-hosting](https://docs.vulngraph.ai/self-hosting/)

## Connect an AI agent (MCP)

Connect Claude Code, Codex, Cursor or another MCP client using OAuth or a scoped API key. Start with `?profile=developer` (up to 11 tools for findings, `get_context_bundle` and code fixes). With `MCP_OAUTH_ISSUER` configured, a person approves the client in a browser:

```sh
claude mcp add --transport http vulngraph 'https://vulngraph.example/api/mcp?profile=developer'
```

For API keys, use **Settings → Access → API Keys**. **Settings → MCP** provides client configuration examples. [Agent access](https://docs.vulngraph.ai/agent-access/) covers roles, account restrictions and OAuth setup.

Other profiles are `context`, `triage` and `full`. Profiles narrow the available tools; credentials and account limits still apply. The built-in MCP prompts `fix-finding` (argument `finding_id`) and `review-this-repo` (`repo`) guide an investigation. `list_findings(repo="org/name")` finds issues on the repo and its graph-linked resources; check its completeness flags. See the [security context primitives](https://docs.vulngraph.ai/context-primitives-spec/) reference.

### Code-fix PR and live verification

1. Call `plan_code_fix` for the finding. It returns source evidence, including `.tf` paths or Terraform addresses when available, `missing_context`, and any review-gate warnings; it abstains when the fix location cannot be established.
2. Follow the gate: `pr_review` uses the repository's review; `vulngraph_approval` requires `propose_code_fix` and a person's approval before opening the PR. Your agent opens it with its own access and never merges it.
3. Call `link_pull_request`. A merge alone proves nothing: after a subsequent cloud sync sees the resource, Vulngraph can show whether the finding resolved or remains open.

Agents can use `propose_knowledge` to suggest missing estate context; proposals remain leads until a person confirms them. Optional opt-in emergency containment uses a separate, human-gated cloud executor. [Code fixes](https://docs.vulngraph.ai/agent-access/#code-fixes-through-pull-requests) · [Notes](https://docs.vulngraph.ai/notes/)

![An agent investigates where to fix a demo finding](docs/images/mcp-where-to-fix-dark.gif)

## What is in the graph

Collected from AWS, GCP, Azure, Oracle Cloud, Kubernetes, GitHub, Cloudflare, Okta and Google Workspace.

| Layer | Contents |
|---|---|
| **Code and CI/CD** | Repos, Terraform with `.tf` paths where known, Kubernetes manifests, GitHub Apps, workflows, OIDC trust |
| **Supply chain** | Images, packages, SBOMs and source commits, matched to OSV, KEV and EPSS |
| **Cloud and Kubernetes** | Compute, load balancers, security groups, DNS, pods, ServiceAccounts, RBAC, internet exposure |
| **Identity, secrets and data** | IAM, groups, 68 CIEM escalation techniques, exposed secrets, Bedrock AgentCore, data classes |
| **Spend and runtime** | AWS Bedrock and EC2 spend anomalies that suggest stolen credentials (`aws_cost_anomaly` findings and `get_cost_security_anomalies`); sampled sensor events |
| **Estate memory** | Human-ratified claims, custom environment labels such as `sandbox (→ dev)`, owners, team rules and `.vulngraph/context.yaml` |

About 950 posture checks run over these layers without an LLM.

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
| **Cost** | AWS billed spend, estimated idle-resource savings and security spend anomalies (`bedrock_spike` and `ec2_spike`). Missing billing data is not $0. [Cost](https://docs.vulngraph.ai/capabilities/#the-cost-page) |
| **Triage and memory** | Inbox (`/decisions`) for decisions and knowledge proposals; Finding Detail offers **Continue with my agent** and inline **Teach Vulngraph**. Environment claims show `<label> (→ <tier>)` when the values differ; an `unobserved` check is a declaration, not independent verification. [Notes](https://docs.vulngraph.ai/notes/) |
| **Operations** | Scheduled detections, alerts, audit trail, connector health and freshness; ClickHouse LZ4 and bounded read caching. |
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
