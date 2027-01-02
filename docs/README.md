---
title: Documentation
description: Install, configure, operate and contribute to Vulngraph.
hide:
  - toc
---

# A self-hosted security graph and estate memory

Vulngraph connects cloud inventory, identities, code and findings in a read-only-by-default graph. Your coding agent can use MCP for evidence, estate memory and fix context, open a pull request with its own access, and check its outcome after a cloud sync.

Collection and scoring need no LLM; people confirm agent-proposed knowledge.

[Run the local demo](getting-started.md#1-run-it-locally){ .md-button .md-button--primary }
[Connect a real account](connecting.md){ .md-button }

<div class="vg-investigation" markdown>

## Trace a package to production

Follow a package through its image to a running service, then identify the repository that ships it.

[Walk through the investigation](guides/deployment-origin.md) · [Worked examples](examples.md)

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
- [Connect your agent](agent-access.md)
- [AWS organization onboarding](onboarding-aws-org.md)
- [Configuration reference](configuration.md)
- [CLI scan without a database](quick-scan.md)

</section>

<section markdown>

## Observe: what is this, and what reaches it?

- [Trace deployment origin](guides/deployment-origin.md)
- [Investigate GitHub Apps and Actions](guides/github-access.md)
- [Query cookbook](queries.md)
- [Security context primitives](context-primitives-spec.md)
- [Security spend anomalies](capabilities.md#security-spend-anomalies)
- [Runtime events](runtime-events.md)

</section>

<section markdown>

## Remember: what does the graph not know?

- [Claims and notes](notes.md#declared-knowledge-claims)
- [`.vulngraph/context.yaml`](notes.md#repo-files-vulngraphcontextyaml)
- [Let agents propose knowledge](agent-access.md#proposing-knowledge)

</section>

<section markdown>

## Evaluate: is it a problem, and where is the fix?

- [Posture checks and CIEM](capabilities.md#posture-checks-and-ciem)
- [Check coverage](cspm-coverage.md)
- [Check a Terraform plan in CI](iac-plan.md)
- [Plan a code fix](agent-access.md#code-fixes-through-pull-requests)
- [Write a `SKILL.md`](skills.md#the-format-skillmd)

</section>

<section markdown>

## Verify: did it change, and was the answer right?

- [Track a PR to the live resource](agent-access.md#code-fixes-through-pull-requests)
- [Report a wrong answer](correctness.md)
- [Connector health](capabilities.md#sync-coverage-and-connector-health)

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

</div>

**Develop:** [Architecture](architecture.md) · [Contributing](../CONTRIBUTING.md) · [Connector SDK](connector-sdk.md) · [Architecture decisions](adr/README.md) · [Governance](../GOVERNANCE.md)

## Scope and freshness

Vulngraph is pre-1.0. The graph models collected configuration; it is not a packet trace,
host EDR or general log SIEM. Scheduled collection and supported triggers update inventory.
Source permissions, coverage and background job completion affect freshness.

Read [posture check coverage](cspm-coverage.md) for check coverage, [ATT&CK coverage](attack-coverage.md) for the MITRE techniques each check labels, [known limitations](known-limitations.md)
for current boundaries, and the [roadmap](https://github.com/vulngraph/vulngraph/blob/main/ROADMAP.md)
for planned work.
