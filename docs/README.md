---
title: Security graph and CSPM
description: An open-source security graph for product security, cloud security, and detection and response.
hide:
  - navigation
  - toc
---

<div class="vg-hero" markdown>

<p class="vg-eyebrow">OPEN SOURCE · SELF-HOSTED · APACHE-2.0</p>

# Your architecture.<br>Your security context.

Vulngraph connects your cloud resources, identities, code and findings in one security graph.
See what you run, understand what can reach it, and respond with evidence.

Built for **product security, cloud security, and detection and response**.
The core works without an LLM. Your infrastructure stays under your control.

[Get started](getting-started.md){ .md-button .md-button--primary }
[Explore the product](examples.md){ .md-button }

</div>

<figure class="vg-product">
  <img src="images/supply-chain-dark.png" width="2000" height="1432" alt="Vulngraph graph explorer connecting a repository, container image, package, running service and internet exposure in the synthetic demo estate.">
  <figcaption>The real graph explorer, using synthetic demo data. Trace a package to a repository, running service and internet exposure.</figcaption>
</figure>

## One map. Three security workflows.

<div class="grid cards vg-use-cases" markdown>

-   **Product security**

    Connect repositories and packages to the workloads that run them. Investigate
    exposed services, deployment relationships and the identities behind your product.

    [Trace risk from code to cloud](use-cases/product-security.md)

-   **Cloud security**

    Bring inventory, CSPM findings and identity paths together. Prioritize configuration
    risks by their context and inspect the evidence behind each relationship.

    [Investigate your cloud posture](use-cases/cloud-security.md)

-   **Detection and response**

    Run scheduled graph detections, route alerts and investigate what changed.
    Review proposed actions before approving a supported response.

    [Turn context into a response](use-cases/detection-response.md)

</div>

## From inventory to a decision

<div class="vg-flow" markdown>

**Collect**
: Read inventory and configuration with your connector permissions.

**Connect**
: Correlate resources, software and identities into an architectural map.

**Investigate**
: Explore exposure, access paths, findings and changes through the UI, Cypher or MCP.

**Respond**
: Inspect the evidence, propose a change and keep a person in control of execution.

</div>

Collection runs on a schedule, with supported webhooks and API requests able to enqueue earlier
updates. Broader native cloud events and consistently low event-to-graph latency are on the
[roadmap](https://github.com/vulngraph/vulngraph/blob/main/ROADMAP.md).

## Designed to be yours

**Run it yourself.** A Go application, Postgres, ClickHouse and an embedded graph engine.
Start with Docker Compose; use Helm when you need a managed deployment.
[Install Vulngraph](getting-started.md).

**Choose whether to use AI.** Inventory, checks, deterministic scoring and graph queries do not
require a model. Add an optional hosted or local model for investigation and proposed responses,
or let your own agents use deterministic MCP tools.
[Understand access and inference costs](agent-access.md).

**Inspect the measurements.** The production correlator uses bounded working sets instead of the
old general 600,000-asset refusal. A million-asset integrated synthetic cohort passed its recorded
checks; larger query fixtures have separate results and resource requirements.
[See sizing, methods and measured limits](performance/sizing.md).

## Start with a question

| What do you need to know? | Start here |
| --- | --- |
| Can I run it and explore without cloud credentials? | [Quickstart and bundled demo](getting-started.md) |
| What can this product observe and establish? | [Capabilities](capabilities.md) and [coverage](cspm-coverage.md) |
| Which grants does it need? | [Connect your environment](connecting.md) |
| What happens to credentials and data? | [Security hardening](security-hardening.md) and [threat model](threat-model.md) |
| How much infrastructure should I allocate? | [Sizing and benchmark evidence](performance/sizing.md) |
| Can my agent query the map? | [Agent access and optional AI](agent-access.md) |

Vulngraph is pre-1.0. Its graph models observed configuration; it is not a packet trace,
host EDR or a general log SIEM. [Known limitations](known-limitations.md) explain where evidence
can be incomplete and what is still being built.
