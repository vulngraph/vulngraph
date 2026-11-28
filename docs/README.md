---
title: Documentation
description: Install, configure, operate and contribute to Vulngraph.
hide:
  - toc
---

# Vulngraph documentation

Vulngraph is a self-hosted security graph and cloud security posture management (CSPM) project.
It collects resources, identities, repositories and findings, then derives relationships for
inventory queries and security analysis. Inventory, correlation, checks and scoring run without an LLM.

New to the project? Start with the [installation guide](getting-started.md), or read the
[capabilities](capabilities.md) and [known limitations](known-limitations.md) before deploying.

<div class="vg-doc-index" markdown>

<section markdown>

## Install and connect

Run the evaluation stack with Docker Compose, explore the bundled demo, then configure
read-only access to your environment.

- [Installation and demo](getting-started.md)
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
- [Worked examples](examples.md)
- [Product security](use-cases/product-security.md)
- [Cloud security](use-cases/cloud-security.md)
- [Detection and response](use-cases/detection-response.md)
- [Agent access and optional AI](agent-access.md)

</section>

<section markdown>

## Operate a deployment

Review permissions and resource requirements before connecting production environments.
The sizing guide distinguishes measured workloads from unvalidated estimates.

- [Production deployment](getting-started.md#6-production)
- [Security hardening](security-hardening.md)
- [Threat model](threat-model.md)
- [Sizing and benchmark evidence](performance/sizing.md)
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
- [Feature specifications](specs/README.md)
- [Governance](../GOVERNANCE.md)

</section>

</div>

## Scope and freshness

Vulngraph is pre-1.0. The graph models collected configuration; it is not a packet trace,
host EDR or general log SIEM. Scheduled collection and supported triggers update inventory.
Source permissions, coverage and background job completion affect freshness.

Read [CSPM coverage](cspm-coverage.md) for check coverage, [known limitations](known-limitations.md)
for current boundaries, and the [roadmap](https://github.com/vulngraph/vulngraph/blob/main/ROADMAP.md)
for planned work. The [full documentation index](reference.md) includes operational guides,
specifications and historical benchmark reports beyond the main navigation.
