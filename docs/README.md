---
title: Documentation
description: Install, configure, operate and contribute to Vulngraph.
hide:
  - toc
---

# A self-hosted security graph

Vulngraph connects cloud inventory, identities, code and findings. Explore relationships in the browser, query the graph, or connect a client over MCP. A person approves each state-changing remediation.

Opt-in AWS `discover_eks` creates and reconciles EKS connectors. GitHub OIDC trust checks and CI-to-cloud scoring connect workflow findings to cloud identities. In Settings, Estate Context shows ownership, connector environments, Kubernetes coverage and declared knowledge. Finding detail has an Action Plan; optional AI Chat shows a live tool trail and offers disposition drafts for a person to confirm.

[Run the local demo](getting-started.md#1-run-it-locally){ .md-button .md-button--primary }
[Connect a real account](connecting.md){ .md-button }

<div class="vg-investigation" markdown>

## Trace a package to production

Follow a package through its image to a running service, then identify the repository that ships it.

[Walk through the investigation](guides/deployment-origin.md)

[![Demo graph connecting the package, image, internet-facing service and source repository](images/supply-chain-dark.png)](guides/deployment-origin.md)

</div>

<div class="vg-doc-index" markdown>

<section markdown>

## Install and connect

Run the evaluation stack with Docker Compose, explore the bundled demo, then configure
read-only access to your environment.

- [Installation and demo](getting-started.md)
- [Choosing a deployment](deployment-options.md): Compose, Helm, ECS Fargate or the CLI
- [Self-hosting](self-hosting.md): what runs on each platform, its settings, and how to split and upgrade
- [Connector setup and permissions](connecting.md)
- [AWS organization onboarding](onboarding-aws-org.md)
- [Configuration reference](configuration.md)
- [CLI scan without a database](quick-scan.md)

</section>

<section markdown>

## Query and investigate

Use the graph explorer, read-only Cypher, scheduled detections or MCP tools to inspect
resources and their relationships.

- [Queries and detections](queries.md)
- [Investigate GitHub Apps and Actions](guides/github-access.md)
- [Trace deployment origin](guides/deployment-origin.md)
- [Worked examples](examples.md)
- [Product security](use-cases/product-security.md)
- [Cloud security](use-cases/cloud-security.md)
- [Detection and response](use-cases/detection-response.md)
- [Agent access and optional AI](agent-access.md): connect an agent with OAuth or a key, limit it to some tools and accounts, and let it propose fixes
- [Security context primitives](context-primitives-spec.md): bounded paths, assertions, coverage and scoped context for MCP clients
- [Notes on assets and findings](notes.md)
- [Correctness reports and truth cases](correctness.md): report a wrong answer, pin it as a truth case, and re-check it after every deploy
- [Runtime events](runtime-events.md): Falco, Tetragon, Sysdig Secure and GuardDuty EKS runtime events on workloads
- [Check a Terraform plan in CI](iac-plan.md)

</section>

<section markdown>

## Operate a deployment

Review permissions and deployment settings before connecting production environments.

- [Production deployment](getting-started.md#6-production)
- [Architecture and scaling](architecture-scaling.md)
- [Security hardening](security-hardening.md)
- [Threat model](threat-model.md)
- [Database migrations](migrations.md)
- [Model providers and costs](llm-providers.md)

</section>

<section markdown>

## Develop and contribute

The architecture documentation describes the services and storage model. The connector SDK
covers adding a source; ADRs record design decisions.

- [Architecture](architecture.md)
- [Contributing](../CONTRIBUTING.md)
- [Connector SDK](connector-sdk.md)
- [Architecture decisions](adr/README.md)
- [Graph engine regression suite](graph-engine-parity.md)
- [Invariant suite](invariants.md)
- [Feature specifications](specs/README.md)
- [Governance](../GOVERNANCE.md)

</section>

</div>

## Scope and freshness

Vulngraph is pre-1.0. The graph models collected configuration; it is not a packet trace,
host EDR or general log SIEM. Scheduled collection and supported triggers update inventory.
Source permissions, coverage and background job completion affect freshness.

Read [posture check coverage](cspm-coverage.md) for check coverage, [ATT&CK coverage](attack-coverage.md) for the MITRE techniques each check labels, [known limitations](known-limitations.md)
for current boundaries, and the [roadmap](https://github.com/vulngraph/vulngraph/blob/main/ROADMAP.md)
for planned work. The [full documentation index](reference.md) includes operational guides
and specifications beyond the main navigation.
