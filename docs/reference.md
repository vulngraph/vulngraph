# Docs

New here? [`getting-started.md`](getting-started.md) takes you from `docker compose up` to a working
install with demo data, then your own cloud, then production. [`examples.md`](examples.md) and
[`queries.md`](queries.md) show what it can do, and [`evaluating.md`](evaluating.md) is for deciding
whether to trust it with access to your cloud. [`threat-model.md`](threat-model.md) sets out the
trust boundaries and what is and is not defended.

The product direction is a self-hosted security graph and CSPM with fast updates after a change and
low operating cost. The [roadmap](../ROADMAP.md) separates today's interfaces from planned event
sources, connectors and auditable agent access. [Inference cost controls](llm-providers.md#controlling-inference-cost)
explain what works without a model and which cheaper-model choices still need evaluation.

To understand the code, start here, in this order:

1. [`architecture.md`](architecture.md) — the architecture overview: the
   stores, the collect → correlate → decide → learn pipeline, and how it is
   kept safe. Read this first.
2. [`adr/README.md`](adr/README.md) — the historical record: significant
   decisions already made, what was considered and rejected, and why. Check
   here before re-proposing something.
3. [`specs/README.md`](specs/README.md) — how a larger change can be proposed
   as a short spec before implementation; a durable decision earns an entry
   in `adr/`.
4. [`connector-sdk.md`](connector-sdk.md) — how to add a collector or check
   in-tree (a source change plus its registration, which the guide locates for
   each). To feed a VM's installed packages from your own scanner, see
   [`iam/byoa-inventory.md`](iam/byoa-inventory.md).

## Reference

- [`capabilities.md`](capabilities.md) — what each part of Vulngraph does, in
  detail, with its limits (the README has the summary).
- [`examples.md`](examples.md) — what it looks like: real screenshots and recordings from the
  bundled demo account, with the queries behind them. [`demo.md`](demo.md) describes that account.
- [`connecting.md`](connecting.md) — step by step for AWS, GCP, Azure, GitHub, Okta, Google Workspace,
  Kubernetes, Oracle Cloud and Cloudflare, including workload identity.
- [`connector-change-events.md`](connector-change-events.md) — refresh a connector from signed provider
  change notifications.
- [`context-primitives-spec.md`](context-primitives-spec.md) — the five MCP security context primitives, tool profiles and evidence contract.
- [`iac-plan.md`](iac-plan.md) — send a Terraform plan from CI and fail the build on posture findings
- [`runtime-events.md`](runtime-events.md) — send Falco, Tetragon, Sysdig Secure
  or GuardDuty EKS runtime events to Vulngraph and see them on the workload they
  happened on.
- [`../ROADMAP.md`](../ROADMAP.md) — where the project is heading, and what it will not do.
- [`faq.md`](faq.md) — short answers on write access, LLMs, egress, freshness and what it is not.
- [`known-limitations.md`](known-limitations.md) — gaps that affect what
  Vulngraph reports, and what it does about each.
- `COVERAGE.md` — CSPM/CIEM check coverage against your own data. Not checked
  in (it reflects whatever estate you point Vulngraph at); generate your own with
  `go run ./cmd/coverage-gen`.
- [`iam/`](iam) — IAM policies and setup for cloud-side read access this
  platform's connectors need (read-only grants, not app config), and the
  minimum GitHub App, Okta and Google Workspace grants
  ([`iam/identity-and-code-connectors.md`](iam/identity-and-code-connectors.md)).
  The built-in cloud roles they name allow more reads than the collectors
  make: AWS `SecurityAudit` and `ViewOnlyAccess` (see
  [`onboarding-aws-org.md#permissions`](onboarding-aws-org.md#permissions)),
  GCP `Viewer` (see [`iam/gcp-cspm-permissions.md`](iam/gcp-cspm-permissions.md),
  which also gives a custom role with only the collector's reads) and Azure
  `Reader`, which is `*/read` on the subscription.
- [`migrations.md`](migrations.md) — migration numbering rules (strict order,
  contiguous numbers) and what enforces them.
- [`performance/sizing.md`](performance/sizing.md) — estate dimensions, measured sizes,
  unvalidated planning budgets and benchmarks to run before rollout.
- [`pipeline-benchmarks.md`](pipeline-benchmarks.md) — generate synthetic inventory
  and measure database work, graph refresh throughput and memory locally or in CI.
- [`performance-assurance.md`](performance-assurance.md) — prioritised performance
  worklist, workload coverage target and evidence required to close the gaps.
- [`graph-engine-parity.md`](graph-engine-parity.md) — the golden regression suite that pins
  the graph engine's answers, how to update it, the benchmark, and how to add your own saved queries.
- [`invariants.md`](invariants.md) — the invariant suite: run it locally, add an invariant or a
  manifest subject, classify a new field, and what exemptions and expected failures mean.

