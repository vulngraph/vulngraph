# Security context primitives

Vulngraph gives a coding agent five read-only MCP tools for questions about live infrastructure.
This guide covers what each one takes and returns, when it refuses to answer, and how to combine
them to review a repository, fix a finding or trace a stolen credential.

| Tool | Question it answers | Does not establish |
| --- | --- | --- |
| [`get_context_bundle`](#get_context_bundle) | What is this repo, service or account, and what matters about it? | That an empty section is clean |
| [`trace_paths`](#trace_paths) | What reaches it, and what can it reach? | That an absent path does not exist |
| [`check_assertions`](#check_assertions) | Does this specific property hold? | `pass`, when the evidence was incomplete |
| [`diff_scope`](#diff_scope) | What changed here recently? | "No changes", when the window was not read |
| [`get_context_coverage`](#get_context_coverage) | Which sources were measured at all? | Anything about a source it marks unknown |

Examples use one fictional estate: the repository `acme/infra` deploys to the AWS account
`payments-eu` (`111122223333`). Each request is the `params` object of an MCP `tools/call`.
Responses are shortened by leaving out fields and list entries; the field names and fixed strings
are the ones the server sends.

## Why raw cloud APIs and scanner JSON are not enough

An agent that can write Terraform can already call `aws` and read a scanner report. It still gets
infrastructure wrong, in five ways.

**It sees the repository, not the deployment.** `main.tf` declares a role. It does not say that
another account trusts that role, that the load balancer in front of the service answers the
internet, or which cluster runs the image. Those facts are spread over IAM, DNS, the cluster and
other repositories. The graph joins them, so one call can start from `repo: "acme/infra"` and end at
live resources.

**It reads a missing answer as zero.** A denied `Describe` call, an unread region and a cluster with
no connector all tend to look like an empty list. Given `"findings": []`, a model will write "no
issues found". Every primitive returns an `honesty` object that separates "read, and empty" from
"not read", and it is the first field of the response.

**It runs out of room.** A raw dump of an account's nodes and edges fills a context window with
resources that don't matter to the change. The primitives default to 9,500 bytes of JSON, roughly
2,500 to 3,000 tokens, with the cap adjustable per call.

**It can poison shared memory.** If agents write straight into a memory that other agents read, one
crafted tag or pull request can teach all of them that "prod is dev" or "fix this in `evil/repo`"
(OWASP ASI06, memory and context poisoning). Here an agent can only propose. The proposal is visible
to the credential that made it and nobody else, until a different person accepts it.

**It treats a merge as a fix.** The Terraform apply may have failed, Argo CD may have drifted, or
another module may set the same attribute. Vulngraph records an outcome only after a later sync has
seen the live resource.

## The five primitives

### Scope selectors

The first four tools take the same selectors, and need at least one. Selectors intersect.

| Selector | Matches |
| --- | --- |
| `repo` | `owner/name`: resources the graph links by deployment, IaC declaration, CI federation or a committed key |
| `service` | A `service` or `app` tag, or the resource name |
| `account_id` | One cloud account |
| `environment` | `prod`, `staging`, `dev` or `unknown`, classified from inventory evidence |
| `owner` | The resolved owner team, including its aliases |
| `tag` | One `key=value` |
| `asset_ids` | Up to 25 exact IDs |

A scope resolves to at most 100 assets. At that bound it is marked truncated, and answers that depend
on having seen everything become unknown. `repo` and `asset_ids` look resources up directly. The
others filter one page of 100 inventory assets, so in a large estate `service` or `tag` alone will
usually be truncated: combine it with `repo`, or search first and pass `asset_ids`.

In `check_assertions` the selectors go inside each assertion's `scope`. `trace_paths` also accepts
`seed_ids` in place of a selector. `get_context_coverage` takes only `account_id` and `environment`,
both optional.

### `get_context_bundle`

Start here. It resolves a scope, then returns lineage, exposure, data, risk and team rules together,
so the agent doesn't have to guess which five calls to make.

| Argument | Values |
| --- | --- |
| `lens` | `threat_model` (default), `code_change`, `incident` |
| `paths` | File or directory prefixes, used by `code_change` |
| `max_assets` | 1–30, default 15 |
| `max_findings` | 1–25, default 10 |
| `max_bytes` | 2,048–102,400, default 9,500 |

**What the lens does.** With `code_change` and `paths`, resources whose declaring file matches a
prefix are ranked first, so they survive the `max_assets` cut, and the prefixes that matched come
back in `scope.matched_paths`. `paths` ranks; it doesn't filter, because a change to one file can
matter through a resource declared in another. `threat_model` and `incident` currently assemble the
same sections in the same order. The lens is echoed in `scope.lens` so the intent is on record.

**The six layers.** Five have a section of their own. The sixth describes the other five, so it comes
first.

| Layer | Where it is | Contents |
| --- | --- | --- |
| Identity and lineage | `identity_and_lineage` | Resources with account, region, environment, owner, repo and declaring path |
| Exposure and trust | `exposure_and_trust` | `exposed_assets`, `iam_roles`, `ci_federation`, `exposed_keys` |
| Data and blast | `data_and_blast` | `sensitive_stores`, `reachable_secrets`, `blast_lower_bound` and its reasons |
| Active risk | `active_risk` | Open, must-fix and known-exploited counts, `top_findings` |
| Human intent | `human_intent` | `ground_rules` and scoped `claims`, each with a `use` |
| Coverage and time | `honesty` and `scope` | What was measured, what was not, and `snapshot_at` |

Ground rules are embedded because many MCP clients don't read resources. An agent that never opens
`vulngraph://knowledge/ground-rules` still sees the rule before it edits.

```json
{
  "name": "get_context_bundle",
  "arguments": {
    "repo": "acme/infra",
    "paths": ["envs/prod/db/"],
    "lens": "code_change"
  }
}
```

```json
{
  "honesty": {
    "graph_ready": true,
    "scope_resolved": true,
    "lineage_known": true,
    "exposure_known": false,
    "data_known": false,
    "risk_known": true,
    "intent_known": true,
    "coverage_gaps": ["connector account mapping is partial"],
    "stale_connectors": [],
    "uncovered_clusters": ["payments-eu-batch"],
    "conflicts": [],
    "warnings": [],
    "snapshot_at": "2027-01-02T09:14:07Z"
  },
  "scope": {
    "lens": "code_change",
    "selector": { "repo": "acme/infra", "paths": ["envs/prod/db/"] },
    "resolved_by": ["repo_graph_lineage"],
    "matched_assets": 5,
    "truncated": false,
    "accounts": ["111122223333"],
    "environments": ["prod"],
    "matched_paths": ["envs/prod/db/"]
  },
  "identity_and_lineage": {
    "components": [
      {
        "id": "arn:aws:rds:eu-west-1:111122223333:db:orders-db",
        "name": "orders-db",
        "type": "rds_instance",
        "provider": "aws",
        "account_id": "111122223333",
        "region": "eu-west-1",
        "environment": "prod",
        "owner": "payments",
        "repo": "acme/infra",
        "path": "envs/prod/db/main.tf"
      }
    ],
    "known": true
  },
  "exposure_and_trust": {
    "exposed_assets": [
      { "name": "orders-alb", "type": "load_balancer", "account_id": "111122223333", "exposed": true }
    ],
    "iam_roles": [
      { "name": "orders-api-task", "is_admin": false, "admin_known": true, "admin_unless_scp": false, "trust_entry": "service", "privesc_count": 0 }
    ],
    "ci_federation": [
      { "role_name": "github-deploy", "trust_entry": "federated", "admin_known": false, "admin_unless_scp": true, "subject_condition": "repo:acme/infra:*" }
    ]
  },
  "data_and_blast": {
    "sensitive_stores": [
      { "name": "orders-db", "type": "rds_instance", "encrypted": "encrypted", "data_classes": ["pii"] }
    ],
    "blast_lower_bound": 14,
    "blast_lower_bound_reasons": ["bounded graph walk; unmodelled reach is not counted"]
  },
  "active_risk": {
    "open_count": 6,
    "must_fix_count": 0,
    "kev_count": 0,
    "top_findings": [
      {
        "check_id": "aws-iam-github-oidc-wildcard-ref",
        "title": "GitHub OIDC role trust allows any repository ref",
        "severity": "medium",
        "resource_name": "github-deploy"
      }
    ]
  },
  "human_intent": {
    "ground_rules": {
      "known": true,
      "claims": [
        {
          "relation": "ground_rule",
          "value": { "text": "Database changes need a restore test before merge" },
          "use": "answer",
          "subject": { "kind": "estate", "id": "estate" },
          "status": "confirmed"
        }
      ]
    },
    "claims": [
      {
        "relation": "environment",
        "value": { "label": "customer-dedicated", "tier": "prod" },
        "use": "answer",
        "subject": { "kind": "account", "id": "111122223333" },
        "status": "confirmed"
      }
    ]
  }
}
```

What an agent should take from this:

- The database is declared in `envs/prod/db/main.tf` and holds PII. Its team calls the account
  `customer-dedicated`, which the UI renders as `customer-dedicated (→ prod)`. The claim is context:
  it does not change `scope.environments`, the `environment` selector or any score.
- Any workflow in `acme/infra`, on any branch, can assume `github-deploy`. That role holds an admin
  grant that only an unread service control policy could be limiting.
- `exposure_known` is `false`, because the cluster `payments-eu-batch` has no working Kubernetes
  connector. `orders-alb` is a real exposure. The list it sits in is not complete.

**Two things to check every time.** `stale_connectors` lists in-scope AWS connectors whose health is
anything but `ok`, including `partial` ones that skipped a region or lacked a permission. It does not
switch `exposure_known` off by itself, so read both. And if a bundle would exceed `max_bytes`, the
server returns `honesty` and `response_truncated` without the sections, never a section cut in the
middle. Narrow the scope or raise `max_bytes`.

### `trace_paths`

It walks typed graph relationships from a scope or from `seed_ids` and returns each path hop by hop.

| Argument | Values |
| --- | --- |
| `seed_ids` | 1–10 starting node IDs; a selector passed alongside narrows them |
| `mode` | One of the modes below; default `all` |
| `target_ids` | 1–10 IDs, required for `point_to_point` |
| `max_hops` | 1–5, default 4 |
| `limit` | 1–30 paths, default 15 |
| `max_bytes` | 2,048–102,400, default 9,500 |

| Mode | Follows |
| --- | --- |
| `inbound_exposure` | Topology and DNS backwards from the resource, to an internet exposure edge |
| `outbound_privilege` | Workload to identity, role assumption, privilege escalation, Kubernetes bindings |
| `data_and_secrets` | Readable and held secrets, data classifications, resource topology |
| `federation_and_sso` | CI and workload federation, group membership, permission sets, committed access keys |
| `point_to_point` | Any loaded relationship, keeping only paths that end at a target |
| `all` | The first four in turn |

Except for `inbound_exposure`, walks follow edges forward. To find which role a repository's CI can
assume, seed the **repository**, because the edge runs from repo to role. To find where a user's key
was committed, seed the **user**.

```json
{
  "name": "trace_paths",
  "arguments": {
    "seed_ids": ["arn:aws:ecs:eu-west-1:111122223333:service/payments-eu/orders-api"],
    "mode": "outbound_privilege",
    "max_hops": 3
  }
}
```

```json
{
  "honesty": {
    "paths_known": true,
    "lower_bound": true,
    "lower_bound_reasons": [
      "paths are bounded by the selected relationships and hop limit",
      "only one shortest continuation per node is explored",
      "IAM data-plane policies and SCPs are not fully modelled",
      "some Kubernetes clusters are not collected"
    ],
    "uncovered_clusters": [
      { "id": "arn:aws:eks:eu-west-1:111122223333:cluster/payments-eu-batch", "name": "payments-eu-batch", "type": "eks_cluster", "account_id": "111122223333" }
    ],
    "truncated": false,
    "warnings": []
  },
  "summary_flags": {
    "internet_reachable": false,
    "reaches_admin": false,
    "reaches_unconfirmed_admin": true,
    "reaches_sensitive_store": false,
    "reaches_secrets": false,
    "cross_account_hops": true
  },
  "paths": [
    {
      "mode": "outbound_privilege",
      "hops": [
        { "name": "orders-api", "type": "ecs_service", "account_id": "111122223333" },
        { "name": "orders-api-task", "type": "iam_role", "account_id": "111122223333", "edge": "ExecutesAs" },
        { "name": "platform-deploy", "type": "iam_role", "account_id": "444455556666", "edge": "CanAssume" }
      ],
      "terminal": {
        "name": "platform-deploy",
        "type": "iam_role",
        "account_id": "444455556666",
        "admin_known": false,
        "admin_unless_scp": true,
        "admin_grant": true
      }
    }
  ]
}
```

**`reaches_admin` is `false` here, and the path still matters.** The service can become `platform-deploy` in
another account. That role's own policies grant admin, but the organization's SCPs were not read, so
Vulngraph can't say whether admin is effective:

| Field | Meaning |
| --- | --- |
| `admin_known: true` with `is_admin` | Enough was read to decide, either way |
| `admin_unless_scp: true` | Identity and boundary policies grant admin; only unread SCPs leave it open |
| `admin_grant: true` | An admin-wide grant exists but is unconfirmed, for example behind a condition or boundary |
| `is_admin` absent | Unknown. It is left out rather than sent as `false` |

Reporting this as "admin" would be a false positive in organizations whose SCPs deny it, and "not
admin" would hide the worst path in the account. `reaches_unconfirmed_admin` gives the agent a third
answer and a next step: read the SCPs.

**`lower_bound` is always `true`.** Every walk is limited by its relationships and hop count, and
`lower_bound_reasons` says which limits applied. `paths_known: false` is worse: a query failed or the
graph was unavailable. An empty `paths` never means "unreachable". If the response outgrows
`max_bytes`, whole paths are dropped from the end and `truncated` is set.

### `check_assertions`

Asking a model "is this safe?" over a page of JSON gives a different answer each time and hides what
it skipped. This tool evaluates named checks in Go code. The same evidence gives the same verdict,
and no model is involved.

| Check | Fails when | Worth knowing |
| --- | --- | --- |
| `not_internet_exposed` | An exposure edge, a public IP, or confirmed **or possible** public access | An uncovered cluster in the same account turns a pass into `unknown` |
| `not_admin` | A role in scope, or one its workloads run as, is confirmed admin | `admin_unless_scp` gives `unknown` |
| `no_privilege_escalation` | A role has escalation findings or a `CanEscalateTo` edge | Unread privileges give `unknown` |
| `sensitive_stores_encrypted` | A store with a data classification is unencrypted | Encryption never observed gives `unknown` |
| `no_kev_findings` | An open finding is on the known-exploited list | |
| `no_must_fix_findings` | An open finding is classed must-fix | Unclassified findings give `unknown` |
| `has_declared_owner` | No owner team could be resolved | Uses resolved ownership (tags, CODEOWNERS and so on), not only declared claims |
| `oidc_subject_constrained` | Federated trust is public, or its subject is empty or a broad wildcard | `repo:acme/infra:*` fails; `repo:acme/infra:ref:refs/heads/main` passes |

One call takes 1–20 assertions, each with its own scope. With `account_id` as the only selector, every
check except `has_declared_owner` and `oidc_subject_constrained` queries the whole account instead of
a 100-asset scope, and returns `unknown` if the account is too large to read in full.

```json
{
  "name": "check_assertions",
  "arguments": {
    "assertions": [
      { "id": "kev", "check": "no_kev_findings", "scope": { "repo": "acme/infra" } },
      { "id": "ci-trust", "check": "oidc_subject_constrained", "scope": { "repo": "acme/infra" } },
      { "id": "db-private", "check": "not_internet_exposed", "scope": { "asset_ids": ["arn:aws:rds:eu-west-1:111122223333:db:orders-db"] } }
    ]
  }
}
```

```json
{
  "honesty": {
    "evaluated": 3,
    "graph_available": true,
    "warnings": [],
    "snapshot_at": "2027-01-02T09:14:09Z"
  },
  "summary": { "total": 3, "pass": 1, "fail": 1, "unknown": 1 },
  "results": [
    {
      "id": "kev",
      "check": "no_kev_findings",
      "verdict": "pass",
      "reason": "no matching open findings observed",
      "evidence": [],
      "coverage_gaps": []
    },
    {
      "id": "ci-trust",
      "check": "oidc_subject_constrained",
      "verdict": "fail",
      "reason": "federated trust has a public or unconstrained subject",
      "evidence": ["arn:aws:iam::111122223333:role/github-deploy"],
      "coverage_gaps": []
    },
    {
      "id": "db-private",
      "check": "not_internet_exposed",
      "verdict": "unknown",
      "reason": "Kubernetes coverage is incomplete",
      "evidence": [],
      "coverage_gaps": ["uncovered Kubernetes cluster: arn:aws:eks:eu-west-1:111122223333:cluster/payments-eu-batch"]
    }
  ]
}
```

The verdicts are asymmetric on purpose:

- **One piece of evidence is enough to fail.** A `fail` stands even when other data is missing, and
  `evidence` holds the IDs that caused it.
- **A pass needs the whole read.** A failed query, a full result page or a truncated scope turns it
  into `unknown`.
- **An empty scope can't pass.** A typo in a selector returns `unknown` with `scope matched 0 assets
  — cannot assert pass on empty scope`.

**Limit:** When connector data is wired, cloud-inventory passes become unknown if a mapped,
enabled connector for a scoped account is unhealthy, has never succeeded, or has excluded or
unreachable regions. Confirmed failures remain failures. Connector-to-account mapping covers AWS
accounts, GCP projects and Azure subscriptions; other connector types and scopes without an account
are not established by this check.
`has_declared_owner` evaluates the selected assets directly. Review `get_context_coverage` before
relying on a pass.

### `diff_scope`

What changed on these resources? Useful before a review, and first in an incident.

| Argument | Values |
| --- | --- |
| `since` | `1h` to `30d`, such as `24h` or `7d`; default 7 days |
| `security_only` | Default `true`: drops renames on assets known to have no findings, and nothing else |
| `limit` | 1–50 events, default 25 |
| `max_bytes` | 2,048–102,400, default 9,500 |

```json
{
  "name": "diff_scope",
  "arguments": { "repo": "acme/infra", "since": "24h" }
}
```

```json
{
  "honesty": {
    "complete": true,
    "drift_known": true,
    "window": "24h0m0s",
    "total_matched": 1,
    "filtered_noise_count": 3,
    "truncated": false
  },
  "by_kind": { "new_exposure": 1 },
  "deltas": [
    {
      "kind": "new_exposure",
      "asset_name": "orders-alb",
      "asset_type": "load_balancer",
      "account_id": "111122223333",
      "region": "eu-west-1",
      "detected_at": "2027-01-02T03:40:12Z",
      "findings_count": 1,
      "findings_known": true
    }
  ]
}
```

`kind` is `new_asset`, `new_exposure`, `removed_exposure` or `changed`. `detected_at` is when a sync
saw the change, not when someone made it.

Empty `deltas` mean "nothing changed" only when `drift_known` and `complete` are both `true`:

| What happened | What comes back |
| --- | --- |
| The drift read failed | Both `false`, with the warning `drift view read failed` |
| The scope matched nothing | Both `false`, with `no assets matched; drift was not read` |
| The window was only partly readable, or the scope was cut | `complete: false`; the counts are a minimum |

The scope resolves against current inventory, so a deleted resource may not match it. Use
`summarize_drift` or `list_drift_events` (`full` profile) for an account-wide view.

### `get_context_coverage`

Before an agent repeats "nothing is exposed", it should find out whether anyone looked.

| Section | Says |
| --- | --- |
| `environments` | Asset counts per environment, from at most 100 assets; `lower_bound` when that page filled |
| `connectors` | Type, enabled state, `health` and last success |
| `kubernetes` | Each managed cluster as `covered`, `no_connector`, `listing_failed` or `connector_disabled` |
| `ownership` | The configured ownership and environment rules |
| `knowledge` | Ground rules, and whether they could be read |
| `graph` | Whether the graph is built, its size and when it was last built |

```json
{
  "name": "get_context_coverage",
  "arguments": { "account_id": "111122223333" }
}
```

```json
{
  "honesty": {
    "connectors_known": false,
    "ownership_known": true,
    "kubernetes_known": true,
    "knowledge_known": true,
    "graph_known": false,
    "snapshot_at": "2027-01-02T09:14:03Z"
  },
  "kubernetes": {
    "known": true,
    "complete": true,
    "clusters_uncovered": 1,
    "clusters_truncated": false,
    "clusters": [
      {
        "cluster_id": "arn:aws:eks:eu-west-1:111122223333:cluster/payments-eu-batch",
        "name": "payments-eu-batch",
        "type": "eks_cluster",
        "account_id": "111122223333",
        "region": "eu-west-1",
        "covered": false,
        "state": "no_connector",
        "reason": "no Kubernetes connector for this cluster"
      }
    ],
    "guidance": "Review Kubernetes connector coverage and enable, connect, or repair the connector for each uncovered cluster."
  },
  "connectors": {
    "known": false,
    "lower_bound": true,
    "connectors_truncated": false,
    "connectors": [
      { "name": "payments-eu", "type": "aws", "account_id": "111122223333", "enabled": true, "health": "partial", "last_success_at": "2027-01-02T08:55:41Z" }
    ]
  },
  "graph": { "known": false }
}
```

Two flags here are `false` because of how the question was asked. Connectors map to accounts for AWS
only, so a list filtered by account can't be called complete, and graph health isn't reported per
account. Call once without arguments for the estate, then once per account for its clusters and
connector.

To trust a negative answer about an account, an agent needs all of these:

1. `graph.ready` is `true` on the call without arguments.
2. The account's connector has `health: "ok"`. `partial` means something was skipped. For providers
   other than AWS, find it in the call without arguments.
3. `kubernetes.complete` is `true` and `clusters_uncovered` is `0`.
4. The tool that gave the answer reports its own flags as known and its scope as not truncated.

If one is missing, the accurate sentence is "no exposure found in what was read; `payments-eu-batch`
is not collected".

## Putting them together

The primitives cover **Observe** and **Evaluate**. Two further steps, **Remember** and **Verify**, go
through proposals and pull-request tracking.

### Scenario A: review a change before writing it

*An engineer asks for a change to the production database module in `acme/infra`. Profile: `triage`.*

| Step | Call | What the agent learns |
| --- | --- | --- |
| 1 | `list_findings(repo="acme/infra")` | Open findings on the repo and the resources it deploys. `repo_complete: false` means the lineage lookup hit a bound |
| 2 | `get_context_bundle(repo="acme/infra", paths=["envs/prod/db/"], lens="code_change")` | `orders-db` holds PII, the account is `customer-dedicated` at tier `prod`, a restore test is required, and CI trust is wide open |
| 3 | `check_assertions(...)` | A baseline to compare after deployment: one pass, one fail, one unknown |

The agent knows all of this before it opens a file. The pull request can mention the restore test,
call out that the database's exposure is unverified because of `payments-eu-batch`, and leave the
unrelated `github-deploy` trust for a separate change.

The [`review-this-repo`](#profiles-and-prompts) prompt runs steps 1 and 2 and asks for a prioritized
fix order. The two calls don't cover identical sets: the bundle also resolves roles the repo's CI can
assume and identities whose keys were committed to it, which `list_findings(repo=...)` does not.

### Scenario B: fix a finding, and teach Vulngraph once

*The finding is `aws-iam-github-oidc-wildcard-ref` on `github-deploy`. Profile: `developer`, with an
admin credential.*

**1. Plan.** `plan_code_fix(finding_id=...)` finds the role in Terraform state, but the address is
declared in more than one file, so no single path is established:

```json
{
  "asset_id": "arn:aws:iam::111122223333:role/github-deploy",
  "abstain": true,
  "declared_known": true,
  "sources": [
    {
      "kind": "fix_location",
      "repo": "acme/infra",
      "path": "",
      "confidence": "high",
      "address": "aws_iam_role.github_deploy",
      "chosen": false
    }
  ],
  "missing_context": ["fix_location_path"],
  "reason": "no repo and file is established: the graph names no strongest repo with a path, and no attested declaration does"
}
```

It abstains, and says what it does have: the repo, the Terraform address and the one missing fact.

**2. Ask.** The agent asks one question: "`aws_iam_role.github_deploy` is declared in more than one
file. Which one manages production?" The engineer answers `envs/prod/ci/github-oidc.tf`.

**3. Remember.** The agent proposes the answer, citing the finding:

```json
{
  "name": "propose_knowledge",
  "arguments": {
    "relation": "deploys_from",
    "subject_kind": "asset",
    "subject_id": "arn:aws:iam::111122223333:role/github-deploy",
    "value": { "repo": "acme/infra", "path": "envs/prod/ci/github-oidc.tf" },
    "evidence": [{ "kind": "finding", "id": "f-oidc-github-deploy" }]
  }
}
```

It is stored as a `lead`. An admin other than the credential's owner accepts it in the Inbox. The
hourly recheck then compares it with the graph, which sees the repo but no path, so the check reads
`unobserved`: nothing confirms the claim and nothing contradicts it. Because a person confirmed it,
it is still served as `answer`. Without that state, the facts a graph can't see would be the ones it
refused to remember.

**4. Plan again.** The declared path now fills the gap, for this agent and every later one:

```json
{
  "abstain": false,
  "target": { "repo": "acme/infra", "path": "envs/prod/ci/github-oidc.tf", "source": "declared", "default_branch": "main" },
  "reviewers": "platform",
  "codeowners": { "state": "matched", "pattern": "/envs/prod/" },
  "gate": {
    "kind": "pr_review",
    "reason": "the default branch requires 1 approving review(s) by people and does not let a later push ride on an approval; CODEOWNERS covers the path and a code owner's review is required",
    "warnings": ["a review rule lists 1 bypass actor(s); verify merge protection before merging"]
  },
  "precedents": {
    "known": true,
    "use": "lead",
    "items": [
      {
        "channel": "pr",
        "same_repo": true,
        "same_path": false,
        "use": "lead",
        "repo": "acme/infra",
        "path": "envs/staging/ci/github-oidc.tf",
        "pr_url": "https://github.com/acme/infra/pull/212",
        "files": ["envs/staging/ci/github-oidc.tf"]
      }
    ]
  }
}
```

`pr_review` means GitHub's own review is the approval. The warning is there because a break-glass
bypass exists, and the human reviewer should know. The precedent shows how the same check was fixed in
staging: a lead to read, not a patch to copy.

If the review rule were missing or unreadable, the gate would be `vulngraph_approval`. The agent then
files `propose_code_fix` and waits for a person. That decision arrives in `get_agent_queue`, which
only the `full` profile lists.

**5. Open and link.** The agent opens the pull request with its own GitHub access and never merges
it. `link_pull_request` reads it back through Vulngraph's read-only GitHub App and refuses unless it
is in the planned repo, targets the default branch and changes the planned path.

**6. Verify.** After the merge, Vulngraph waits for the live resource:

| What later syncs show | Shown on the finding |
| --- | --- |
| The finding resolved after the merge, and the resource was seen after it | Resolved after PR #218 merged |
| The resource was seen more than 24 hours after the merge, and the finding is still open | Merged, but the resource is unchanged |
| The resource has not been seen since | Waiting for the next sync |

The first row is correlation. Something else may have fixed the role in the same window, so the
wording doesn't credit the pull request. Over MCP, `get_finding_context` carries the finding's
`resolved_at` and `resolution_reason`.

The [`fix-finding`](#profiles-and-prompts) prompt walks an agent through this sequence.

### Scenario C: trace stolen credentials from a bill

*Bedrock spend appears in an account that has never used it. Profile: `full`, with an admin
credential for the last step.*

**1. Look at spend.** `get_cost_security_anomalies()` takes no arguments:

```json
{
  "status": "partial",
  "reason": "some connectors or accounts could not be judged; see connectors and accounts",
  "finding_source": "aws_cost_anomaly",
  "accounts_evaluated": 11,
  "anomalies": [
    {
      "rule": "bedrock_no_baseline",
      "threat": "llmjacking",
      "family": "bedrock",
      "account_id": "111122223333",
      "region": "us-west-2",
      "region_known": true,
      "reason": "$412.60 of Amazon Bedrock spend in us-west-2 on 2027-01-01; the account had no Bedrock spend in the 28-day baseline",
      "amount_usd": 412.6,
      "baseline_known": false,
      "baseline_days": 28,
      "observed_date": "2027-01-01",
      "provisional": true
    }
  ]
}
```

| Rules | Suggest |
| --- | --- |
| `bedrock_no_baseline`, `bedrock_spike`, `bedrock_unusual_region` | Stolen credentials used to run models |
| `ec2_spike`, `ec2_new_instance_family`, `ec2_new_large_instance_type`, `ec2_unusual_region` | Cryptomining |

**This is a late signal.** Spend is collected every six hours, Cost Explorer's newest day is
yesterday, and AWS can still revise that day, hence `provisional`. It can catch abuse that nothing
else reported. It is not real-time detection. An empty list means "nothing found" only when `status`
is `evaluated`. Here one account or connector could not be judged.

**2. Find a principal.** Cost data names an account, never an identity. The matching finding
(`list_findings(source="aws_cost_anomaly")`, then `get_finding_context`) lists related open GuardDuty
findings and the principal they name, if there are any.

**3. See what changed.** `diff_scope(account_id="111122223333", since="7d")` shows new resources and
exposure. An account with 100 or more assets is cut, so narrow by service or asset if `complete` is
`false`.

**4. Trace the ways in.** For a suspect role or user:

- `get_context_bundle(asset_ids=[...], lens="incident")` returns `ci_federation`, with the subject
  each trust accepts, and `exposed_keys`.
- `trace_paths(seed_ids=["<user ARN>"], mode="federation_and_sso")` follows `KeyExposedIn` to the
  repository holding a committed key.
- `trace_paths(seed_ids=["acme/infra"], mode="federation_and_sso")` follows `FederatedAccess` to
  the roles that repository's workflows can assume.

**5. Confirm.** The graph shows who *could* have done it. `get_cloudtrail_events` shows who did. It is
a live, audited AWS read, and needs an admin credential by default.

## Profiles and prompts

Select a profile with `?profile=` on the MCP URL or the `X-Vulngraph-MCP-Profile` header. The default
is `full`. A profile hides tools. It never grants one, and a tool is listed only when its service is
configured.

| Tool | `developer` (11) | `context` (12) | `triage` (27) | Account-limited credential |
| --- | :---: | :---: | :---: | --- |
| `get_context_bundle` | ✓ | ✓ | ✓ | Yes, without repository lineage |
| `trace_paths` | | ✓ | ✓ | Yes |
| `check_assertions` | | ✓ | ✓ | Yes; `has_declared_owner` is `unknown` |
| `diff_scope` | | ✓ | ✓ | Yes, with change values blanked |
| `get_context_coverage` | | ✓ | ✓ | Yes, without connector names or estate totals |
| `list_findings` | ✓ | ✓ | ✓ | Yes, without `repo` |
| `get_asset_context`, `search_assets` | ✓ | ✓ | ✓ | Yes |
| `get_finding_context` | ✓ | ✓ | ✓ | No |
| `list_skills`, `get_skill` | ✓ | ✓ | ✓ | Yes |
| `run_cypher` | | ✓ | ✓ | Yes |
| `plan_code_fix` | ✓ | | ✓ | No |
| `propose_code_fix`, `link_pull_request` (admin) | ✓ | | ✓ | No |
| `propose_knowledge` (admin) | ✓ | | ✓ | Yes, for an asset or account in scope |
| `add_note` (admin) | | | ✓ | No |
| `live_aws_describe`, `get_cloudtrail_events` (admin by default) | | | ✓ | No |
| `investigate_resource`, `get_alert_context`, `list_notes`, `report_incorrect` | | | ✓ | No |
| `search_knowledge`, `get_graph_schema`, `validate_cypher`, `list_graph_examples` | | | ✓ | Yes |

`full` lists every registered tool, including `get_cost_security_anomalies` and `get_agent_queue`,
which no narrower profile has.

- **(admin)** tools refuse a credential without the admin role. `propose_knowledge` and
  `link_pull_request` also need an API key or agent token rather than a browser session, so the
  proposal and the pull request have an accountable agent behind them.
- **Account-limited** credentials carry `allowed_accounts`. For them `repo`, `owner` and `service`
  selectors are refused, because repositories belong to no account.

| Prompt | Argument | Available in | Starts with |
| --- | --- | --- | --- |
| `fix-finding` | `finding_id` | `developer`, `triage`, `full` | `get_finding_context`, `plan_code_fix` |
| `review-this-repo` | `repo` (`org/name`) | All four | `list_findings`, `get_context_bundle` |

Neither prompt is offered to an account-limited credential. [Agent access](agent-access.md) covers
OAuth, keys and limits.

## Invariants

These hold across all five tools.

### Evidence

- **`honesty` comes first.** It is the first field, and when a response must be cut it is the last to
  go. If even `honesty` doesn't fit, it is replaced by a statement that no safety conclusion can be
  drawn.
- **Unknown has its own value.** `admin_known`, `exposure_known` and `findings_known` are separate
  from the values they qualify. Encryption reads `encrypted`, `unencrypted` or `unknown`; in Cypher
  the `encrypted` property is `1`, `0` or `2`, and `2` is unknown, not true.
- **Conflicts are reported, not settled.** If two repositories have equal evidence, or a person and
  the graph name different ones, `plan_code_fix` abstains and returns both. Conflicting graph and
  ownership evidence also appears in the bundle's `honesty.conflicts`.

### Memory

- **A claim's `use` says how far to rely on it.** `answer` can be cited. `verify_first` needs a fresh
  check. `lead` is a hint. A claim that can't be relied on at all is not shown; the response says only
  that one was withheld.
- **An agent can't ratify itself.** Accepting a proposal takes a signed-in admin who doesn't own the
  proposing credential, and the content hash of exactly what was reviewed. Proposals expire within 30
  days. See [Notes](notes.md).

Asset and account claims about repos and teams are also rechecked hourly against the graph:

| Check | Meaning | `use` of a confirmed claim |
| --- | --- | --- |
| `fresh` | Evidence agrees | `answer` |
| `unobserved` | Evidence was readable and neither confirms nor contradicts | `answer`, as a declaration |
| `contradicted` | Evidence names something else | `verify_first` |
| `missing` | The asset left the inventory | Withheld |
| `unknown` | Evidence could not be read | Withheld for an asset, `verify_first` for an account |

A check older than three hours, or a claim past its `verify_by` date, drops `answer` to
`verify_first`. Ground rules and environment labels have nothing in the graph to compare with and
rely on `verify_by`.

### Isolation

- **Account limits apply before counting.** An out-of-scope asset reads as absent, and a claim outside
  the limit is not listed, counted or hinted at.
- **Results are data.** Each one is wrapped in `<<<UNTRUSTED>>>` … `<<<END UNTRUSTED>>>`, and marker
  text inside resource names or findings is escaped. Fencing helps a model separate data from
  instructions; it can't force it to. That is why writes go through roles, gates and people.
- **Truncation is announced outside the fence.** `response_truncated` is in the payload, and a second
  content block repeats it where fenced data can't forge it.

| Over the cap | What is kept |
| --- | --- |
| `trace_paths` | `honesty`, flags and as many whole paths as fit |
| `check_assertions`, `diff_scope` | `honesty`, totals and as many whole rows as fit |
| `get_context_bundle`, `get_context_coverage` | `honesty` alone; narrow the call or raise `max_bytes` |
