<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img alt="Vulngraph" src="docs/images/logo-light.svg" width="420">
</picture>

**The self-hosted security graph that shows coding agents what their code touches in production.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0f766e?style=flat-square)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/vulngraph/vulngraph?style=flat-square&color=0f766e)](https://github.com/vulngraph/vulngraph/releases)
[![Go version](https://img.shields.io/github/go-mod/go-version/vulngraph/vulngraph?style=flat-square&color=0f766e)](go.mod)
[![Docs](https://img.shields.io/badge/docs-docs.vulngraph.ai-0f766e?style=flat-square)](https://docs.vulngraph.ai/)

[Website](https://vulngraph.ai/) · [Documentation](https://docs.vulngraph.ai/) · [Quickstart](#quickstart) · [Agent primitives](https://docs.vulngraph.ai/context-primitives-spec/) · [Examples](https://docs.vulngraph.ai/examples/) · [Roadmap](ROADMAP.md)

</div>

Vulngraph connects your cloud accounts, clusters, identities, repositories and findings in one graph. Coding agents query it over MCP to see what a change touches, where a fix belongs and whether it worked.

![Demo investigation tracing repositories to workloads and an internet exposure path](docs/images/hero-dark.gif)

## How it works

Your agent does the reasoning, edits the code and opens the pull request. Vulngraph supplies the facts, in four stages:

| Stage | What happens |
|---|---|
| **Observe** | The agent asks about a repo, service or account and gets its live resources, exposure, identities, data and findings. |
| **Remember** | It proposes what an engineer told it, such as which file deploys a role. Other agents see that only after a person accepts it. |
| **Evaluate** | It checks specific properties, each answered `pass`, `fail` or `unknown`, and asks where the fix goes. |
| **Verify** | After the merge, later cloud syncs show whether the finding resolved or the live resource is unchanged. |

For example, before changing `acme/infra` an agent gets this back (shortened):

```jsonc
// get_context_bundle: what does this repo run, and what has the team said about it?
{
  "honesty": { "exposure_known": false, "uncovered_clusters": ["payments-eu-batch"] },
  "exposure_and_trust": { "exposed_assets": [{ "name": "orders-alb", "type": "load_balancer", "exposed": true }] },
  "human_intent": { "claims": [{ "relation": "environment", "value": { "label": "customer-dedicated", "tier": "prod" }, "use": "answer" }] }
}

// check_assertions: which properties hold?
{
  "results": [
    { "check": "no_kev_findings", "verdict": "pass" },
    { "check": "oidc_subject_constrained", "verdict": "fail", "evidence": ["arn:aws:iam::111122223333:role/github-deploy"] },
    { "check": "not_internet_exposed", "verdict": "unknown", "reason": "Kubernetes coverage is incomplete" }
  ]
}

// plan_code_fix: where does the fix for github-deploy go, and who approves it?
{
  "target": { "repo": "acme/infra", "path": "envs/prod/ci/github-oidc.tf" },
  "gate": { "kind": "pr_review" }
}
```

`orders-alb` is exposed to the internet, and the team calls this account `customer-dedicated (→ prod)`. The CI deploy role trusts any branch, and the fix belongs in one `.tf` file. One cluster was never read, so the exposure check returns `unknown` instead of passing. Had the file not been established, `plan_code_fix` would have declined to guess and named the gap in `missing_context`.

**[Read the security context primitives deep dive →](https://docs.vulngraph.ai/context-primitives-spec/)**

## Quickstart

### 1. Scan from the command line

No database, and nothing is stored. Scan the bundled demo, or an AWS account using the credentials in your environment:

```sh
curl -fsSL https://github.com/vulngraph/vulngraph/releases/latest/download/install.sh | sh
vulngraph scan demo
vulngraph scan aws
```

![Quick scan of the demo account](docs/images/quick-scan-dark.gif)

### 2. Run the full stack

The graph, UI and MCP endpoint run with Docker Compose v2.24+ on AMD64 or ARM64:

```sh
git clone https://github.com/vulngraph/vulngraph
cd vulngraph/deploy/docker-compose
docker compose up -d
docker compose exec serve /graph user create --email you@example.com --role admin
```

Open http://localhost:8080, sign in with the printed password and add the **demo** connector. Then [connect your own accounts](https://docs.vulngraph.ai/connecting/), or deploy with [Helm or ECS Fargate](https://docs.vulngraph.ai/deployment-options/). The [self-hosting guide](https://docs.vulngraph.ai/self-hosting/) covers production.

### 3. Connect your coding agent

Claude Code, Codex, Cursor and other MCP clients connect to your deployment's URL. With [OAuth configured](https://docs.vulngraph.ai/agent-access/#connect-a-client-with-oauth), a person approves the client in a browser; otherwise create an API key under **Settings → Access → API Keys**.

```sh
claude mcp add --transport http vulngraph 'https://vulngraph.example/api/mcp?profile=developer'
```

Start with one of the built-in prompts:

- `review-this-repo` summarizes what a repository deploys and proposes a fix order. It builds on `list_findings(repo="org/name")`, which covers the repo and the resources the graph links to it.
- `fix-finding` takes one finding from evidence to pull request.

A fix goes through three steps:

1. **Plan.** `plan_code_fix` returns the repo, file, reviewers and approval gate, or says what is missing. If the repo's own review rules aren't enough, a person approves the plan in Vulngraph first.
2. **Open and link.** The agent opens the pull request with its own GitHub access and records it with `link_pull_request`. It never merges.
3. **Verify.** Once a later sync has seen the resource, the finding shows "Resolved after PR #N merged", or that the resource is unchanged. The first is correlation, not proof that the pull request did it.

![An agent investigates where to fix a demo finding](docs/images/mcp-where-to-fix-dark.gif)

The `developer` profile has up to 11 tools for findings, context and code fixes. Use `triage` to add `check_assertions`, `trace_paths` and the other investigation tools. Reading works with a read-only credential; proposing knowledge or a fix and linking a pull request need an admin one. [Profiles, roles and account limits](https://docs.vulngraph.ai/agent-access/)

## What's in the graph

Vulngraph collects from AWS, GCP, Azure, Oracle Cloud, Kubernetes, GitHub, Cloudflare, Okta and Google Workspace. About 950 posture checks run over the result, and neither they nor the scoring need an LLM.

| Layer | Contents |
|---|---|
| **Code and CI/CD** | Repos, Terraform with `.tf` paths where known, Kubernetes manifests, GitHub Apps, workflows, OIDC trust |
| **Supply chain** | Images, packages, SBOMs and source commits, matched to OSV, KEV and EPSS |
| **Cloud and Kubernetes** | Compute, load balancers, security groups, DNS, pods, ServiceAccounts, RBAC, internet exposure |
| **Identity, secrets and data** | IAM, groups, 68 CIEM escalation techniques, exposed secrets, Bedrock AgentCore, data classes |
| **Spend and runtime** | AWS Bedrock and EC2 spend spikes that suggest stolen credentials, usually visible a day later because Cost Explorer lags; sampled runtime sensor events |
| **Estate memory** | Facts a person confirmed: owners, team rules, deploy paths, and environment labels such as `sandbox (→ dev)`; plus what each repo declares in `.vulngraph/context.yaml` |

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
| **Operations** | Scheduled syncs, GitHub webhooks, signed change notifications and an AWS security-group queue; partial syncs name what they left unread. Scheduled detections, alerts and an audit trail. [Connector health](https://docs.vulngraph.ai/capabilities/#sync-coverage-and-connector-health) |

</details>

## Architecture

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

One Go binary runs every role, together or as separate processes; ClickHouse is the graph's source of truth, and the in-memory engine is a projection of it. [Architecture](https://docs.vulngraph.ai/architecture/) · [Scaling](https://docs.vulngraph.ai/architecture-scaling/)

## Security

- **Read-only by default.** Vulngraph reads cloud APIs; it is not a host agent or a SIEM. It never opens or merges a pull request, and remediating a cloud resource is opt-in and needs a person's approval. Opt-in snapshot scanning and queue consumption make their own documented writes. Each connector's permissions are listed in [`docs/iam/`](docs/iam).
- **Unknown is never clean.** A denied permission, an unread region or a cluster with no connector is reported as a gap, not as zero findings. See [known limitations](https://docs.vulngraph.ai/known-limitations/).
- **Isolated credentials.** Connector secrets are encrypted at rest, and the Helm disk-reader pod holds no encryption key, LLM key or ambient cloud identity. [Details](https://docs.vulngraph.ai/security-hardening/#credential-isolation)
- **Documented egress.** There is no usage telemetry. OSV package lookups and `crt.sh` domain monitoring are on by default; [every destination is listed](https://docs.vulngraph.ai/configuration/#network-egress).
- **Verifiable releases.** Images are signed, with provenance and SBOMs: [verify one](deploy/README.md#verifying-a-release-image) or read the [threat model](https://docs.vulngraph.ai/threat-model/). Report vulnerabilities [privately](https://github.com/vulngraph/vulngraph/security/advisories/new); see [`SECURITY.md`](SECURITY.md).

## Community & License

Vulngraph is pre-1.0, so APIs, the graph schema and configuration may change; the [changelog](CHANGELOG.md) and [roadmap](ROADMAP.md) track what does.

Ask in [Discussions](https://github.com/vulngraph/vulngraph/discussions), report bugs in [Issues](https://github.com/vulngraph/vulngraph/issues), and read [CONTRIBUTING.md](CONTRIBUTING.md) before sending a change. See also [SUPPORT.md](SUPPORT.md), [GOVERNANCE.md](GOVERNANCE.md) and the [code of conduct](CODE_OF_CONDUCT.md).

Licensed under [Apache-2.0](LICENSE). Vulngraph is independent of the vendors named here, whose names are trademarks of their owners. `CIS-` check IDs are Vulngraph labels, not official CIS recommendation numbers. See [NOTICE](NOTICE).

<details>
<summary>Acknowledgements</summary>

Vulngraph builds on ideas from [Cartography](https://github.com/cartography-cncf/cartography), [Prowler](https://github.com/prowler-cloud/prowler), [ScoutSuite](https://github.com/nccgroup/ScoutSuite), [Steampipe](https://github.com/turbot/steampipe) and [CloudQuery](https://github.com/cloudquery/cloudquery). Prowler compliance mappings are one of the sources behind ours; see [NOTICE](NOTICE).

</details>
