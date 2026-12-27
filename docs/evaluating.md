# Evaluating Vulngraph

For anyone deciding whether to try it: what it needs, how to try it without risk, and where to check each
claim in the code.

## At a glance

| | |
|---|---|
| What it is | A self-hosted security graph: inventory, modeled attack paths, posture checks, vulnerability scanning, change history and contextual risk ranking. |
| License | Apache-2.0 |
| Stack | One Go binary (`serve`, `worker`, `scanner`), Postgres, ClickHouse, an embedded React UI, and an in-memory Go graph engine for read-only Cypher. |
| Sources | AWS, GCP, Azure, GitHub and Kubernetes, plus Okta and Google Workspace identity. Oracle Cloud and Cloudflare are inventory with a smaller set of checks. |
| Coverage | About 950 posture checks with CIS Benchmark and AWS FSBP mapping, 68 privilege-escalation techniques across AWS, GCP and Azure. |
| Access it needs | Read-only. Connectors start in `read_only` mode, and the executor rejects every action on one before it makes any cloud call. |
| LLM | Optional. The core map and deterministic checks do not need inference. Hosted/local models and external agents are supported through their documented interfaces. |
| Freshness | Scheduled reconciliation, writes in an AWS account's CloudTrail event history (read every 5 minutes, no setup), GitHub webhooks, signed change notifications and API-triggered syncs, each of which requests a full connector sync, plus a targeted refresh of one EC2 security group from a queue. Resource-level event ingestion for other services and a general event-to-graph latency guarantee are not implemented. |
| Status | Pre-1.0, one maintainer, built with AI coding assistance. MCP clients connect with OAuth; general continuous agents remain planned. |

## Choosing it for a security team

Vulngraph is an alternative to evaluate when you want a self-hosted infrastructure graph with
posture checks and investigation workflows. The [sizing evidence](performance/sizing.md) reports the
workloads that have been measured and their limits. There is no matched benchmark comparing its hosting
cost or sync speed with Cartography or a commercial CNAPP.

Cloud security teams can maintain collection and posture checks. Product security teams can use the
same evidence to investigate architectural changes, trace affected software to workloads and owners,
and prepare threat models. These uses depend on the relationships actually collected:

| Question | Useful evidence today | What it does not establish alone |
|---|---|---|
| What changed in a service's exposure or identity? | Inventory diffs, modeled paths and declared/live relationships | An instantaneous view of every event, or a complete simulation of a proposed architecture |
| Where does this vulnerable package matter? | Package/workload relationships, exposure, findings and repository lineage | Exploitation, loaded-code execution or complete package coverage when inventory is partial |
| How should an external alert be investigated? | Identifier resolution and bounded exposure, findings and blast-radius context | A SIEM timeline or runtime detection/response |
| Which product boundaries need review? | Collected identities, dependencies, tags and ownership | Application authorization, tenant isolation or customer-data access without additional product evidence |

Start with representative questions that have independently known answers. Check missing permissions,
stale sources, cross-account paths and deletion/reappearance as well as successful queries. For AI,
measure correct, evidence-backed investigations and their cost; a model's confident answer is not a
security validation. [Inference cost controls](llm-providers.md#controlling-inference-cost) separate
implemented options from cheaper-model candidates that still need evaluation.

## Try it with no credentials

The bundled demo is a fictional AWS account. It makes no cloud calls.

```sh
git clone https://github.com/vulngraph/vulngraph
cd vulngraph/deploy/docker-compose
docker compose up -d
docker compose exec serve /graph scan demo     # the checks, no database needed
```

[Getting started](getting-started.md) shows how to load the demo into the UI, and
[examples](examples.md) shows what you will see.

## If you connect a real account

Use a sandbox or a read-only role first. Do not hand a new tool broader access than it needs.

- **Read-only by default.** For AWS the role is `SecurityAudit` plus `ViewOnlyAccess` plus a short list of
  extra reads. The CloudFormation template is
  [`deploy/aws/graph-readonly-role.yaml`](../deploy/aws/graph-readonly-role.yaml) and the reasoning for each
  extra is in [`onboarding-aws-org.md`](onboarding-aws-org.md). Read the template before you apply it.
- **No write access unless you grant it twice.** A connector must be switched to `read_write` by an admin,
  its role must be given the write permissions, and every state-changing action then needs an admin's explicit
  request. Destructive actions also need a second admin's approval. An API key cannot switch a connector to
  `read_write` ([details](security-hardening.md#connectors-and-remediation)).
- **Nothing remediates on its own.** Only read-only `observe` actions run without a person; every
  state-changing action is proposed and waits for a person's approval ([ADR 087](adr/087-no-autonomous-remediation.md)).
- **Credentials are isolated.** With the Helm chart, opt-in disk reads run in a scanner pod with no
  encryption key, LLM key or cloud identity (Docker Compose runs them in the worker, and the ECS module has
  no scanner). On ClickHouse the application's user cannot change the schema or rewrite the audit log; on
  Postgres, serve and the worker connect as `graph`, which owns the database.
- **You can see every outbound connection.** They are listed in
  [configuration](configuration.md#network-egress), each with a switch, and `OFFLINE_MODE=true` turns off the
  ones that can be.

## Check the claims in the code

| Claim | Where to look |
|---|---|
| Privilege escalation honours Deny, permission boundaries and SCPs | `internal/app/ciem/evaluator.go` and the tests beside it |
| Exposure needs a public entry point and a permissive path | `internal/app/correlate/reachability.go` |
| The graph only reads fresh edges | `TestGraphEdgesReadersApplyFreshness` in `internal/graphschema` |
| Nothing state-changing runs without a person | `TestAutoExecuteGateRequiresKnownEvidence`, `TestGate_NoStateChangingInputIsAutonomous` in `internal/policy`; `TestOnlyHumanTransportsBuildExecutionRequests` in `internal/app/executor` |
| Every write route is role-gated | `TestEveryWriteRouteIsGatedOrExempt` in `internal/httpsrv` |
| Data it could not read is not reported as clean | the "degraded input" rule in [`AGENTS.md`](../AGENTS.md) and the tests that pin it |
| A blast radius with no current correlation sweep behind it is unmeasured, never 0 | `TestBlastRadius_StaleSweepIsUnmeasured` in `internal/app/asset` and `internal/app/enrich` |
| Reach reads unknown, never contained, without a fresh exposure sweep | `TestAllEdges_ExposureUnsweptAgreesWithExposureTier` in `internal/app/asset` |
| A served "not reached" expires with the exposure sweep behind it | `TestServedReach_NotReachedExpiresWithTheSweepBehindIt` in `internal/app/graphstore` |
| A vulnerable package is contained only with runtime proof and every deploy path read | `TestAssessSupplyChainMustFix_ContainedNeedsEveryDeployPathRead` in `internal/app/enrich` |
| An AWS role's or user's blast radius is a lower bound, and a small floor is never a small blast | `TestBlastRadius_AWSIdentityIsALowerBound` in `internal/app/asset`; `TestAssessMustFix_LowerBoundBlastIsNeverSmall` in `internal/app/enrich` |
| A partial AWS sync always names its cause | `TestEveryAWSPartialFlagNamesItsCause` in `internal/collect/aws` |

## How much is behind it

The repository has Go unit and real Postgres/ClickHouse integration suites, native graph tests and
frontend tests. A separate harness mutates catalogued structural guards and fails if the guard does not
reject its regression. CI runs lint, tests, secret scanning and CodeQL. Test counts and passing checks
do not establish complete estate coverage; the [performance worklist](performance-assurance.md) keeps
required scenarios and unmeasured gaps explicit.

## Missed paths and false negatives

In a security graph the dangerous bug is the quiet one: a privilege-escalation path that is not drawn, so the
result looks clean. The code is written against that failure:

- **Missing data is unknown, never clean.** A collector that could not read something records that it could
  not, and checks that depend on it stay silent instead of passing. The project rule is "a zero value is not a
  measurement" ([`AGENTS.md`](../AGENTS.md)), and tests pin it for the paths that matter. For example, an
  unreadable permission boundary or SCP fails open, so it can only add findings, never hide one. A blast
  radius no current correlation sweep stands behind is unmeasured, not 0, and an AWS role's is a floor
  ("at least N"); internet reach without a fresh exposure sweep is unknown, not contained, even in a
  graph built before the sweep went stale; a package is contained only when every place it runs was
  read; and a sync that did not read everything names what it missed and is `partial`, or `in_progress`
  only when a budget alone explains it and every part it skipped was read in full within 24 hours.
- **Completeness is proven before anything is deleted.** A sweep that did not list every page cannot mark
  resources as gone or findings as fixed.
- **The gaps are written down.** [Known limitations](known-limitations.md) lists what it does not model, such
  as network ACLs in exposure, some GCP firewall policy cases and EKS Pod Identity, and the compliance rollup shows
  controls it cannot assess as unknown. Treat a clean result as "clean within what it reads", and run it
  beside your other tools, not instead of them.

## Prompt injection and the approval step

Resource tags, repository names and finding titles are text an attacker can choose, and an LLM may read them.
The design assumes that text is hostile:

- **Untrusted text is fenced.** Everything a cloud or scanner returned is wrapped in markers that the model is
  told to treat as data, and one shared escaper (`pkg/promptfence`) neutralises any attempt to forge the end
  marker. Fencing reduces the risk and cannot remove it, so it is not the control that matters.
- **The model cannot invent an action.** Remediation is a fixed catalogue of typed actions, such as
  `sg_rule_remove`, `s3_block_public` and `iam_key_disable`. An unknown action is rejected, parameters are
  validated, and a dry run shows the plan. The model chooses among them and cannot widen what one does.
- **A person approves, and an agent cannot approve for itself.** A read-only connector rejects every action
  before any cloud call. Executions from an API key or an MCP client always need a grant minted by a
  different admin from a signed-in session, and a key can never mint a grant. A grant expires in 10 minutes and
  works once. Destructive actions also need a second admin.
- **Every execution is recorded first.** An intent row is written before the cloud call, and the call is
  refused if it cannot be written. Routine actions can be undone from the request and audit row.
- **Limits.** The two-person rule compares user ids, so it does not stop one person who holds two admin
  accounts. An approver must have been an admin for at least 24 hours by default (counted from account creation or promotion to admin, whichever is later), and
  [security hardening](security-hardening.md#connectors-and-remediation) says how to narrow this further.

## Audit it yourself in five minutes

```sh
git clone https://github.com/vulngraph/vulngraph && cd vulngraph

gitleaks dir .                       # secrets; CI runs this on every change, with no allowlist file
grep -n '^FROM\|^USER' Dockerfile    # every base image is pinned by digest; the runtime user is nonroot
ls scripts                           # helper scripts
go list -m all | wc -l               # inspect the current module count
grep -rn 'http.Client{' --include='*.go' . | grep -v _test    # HTTP clients are built only in pkg/safenet
grep -n 'permissions' -A1 .github/workflows/*.yaml            # workflows default to read-only
grep -n 'Reject read-only' -B2 -A3 internal/app/executor/service.go   # approved actions: one of two paths that change a cloud
ls internal/scanner/diskscan/snapshotter                      # the other: opt-in disk-scan snapshots (AWS, Azure)
```

The frontend has 9 production dependencies. The first thing to read is
[`docs/security-hardening.md`](security-hardening.md); the second is
[`docs/configuration.md`](configuration.md#network-egress), which lists every outbound connection. The [threat model](threat-model.md) puts the boundaries and the undefended cases in one place.

## What to know before relying on it

- **Limits.** [Known limitations](known-limitations.md) lists the gaps that affect what it reports, such as
  network ACLs not being applied to exposure, and GCP firewall policy cases (unread host projects,
  advanced selectors, ambiguous ordering) that leave a VM at possible exposure.
- **Age and history.** This repository starts at the first public release. Earlier development history was
  not published, so the commit count says little about how much is behind it. Pre-1.0 means APIs and the
  schema can change.
- **AI-assisted development.** It is built with AI coding assistants under written rules
  ([`AGENTS.md`](../AGENTS.md)), and every change goes through the same tests and checks as any other.
- **Internal use before release.** It ran internally, including in production, for a while before being
  open sourced. Report
  vulnerabilities privately through [GitHub security advisories](https://github.com/vulngraph/vulngraph/security/advisories/new)
  or as described in [`SECURITY.md`](../SECURITY.md).
