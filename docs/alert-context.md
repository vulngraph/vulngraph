# Alert context for SIEM and SOC agents

An alert carries IPs, ARNs, instance ids, hostnames and emails. It does not
carry Vulngraph asset ids. `get_alert_context` (MCP) and `POST /api/context/alert`
(REST) take those raw identifiers, resolve them to assets in the graph, and
return one bounded context per asset in a single call.

Read-only. Any authenticated role may call it, including an API key with
`read` scope (the MCP endpoint is `POST /api/mcp`, authenticated like every
other tool). Credentials limited by `allowed_accounts` cannot call `get_alert_context`.

## Identifiers and resolution

Send up to 10 identifiers of any mix. Each is resolved independently and every
one appears in the response, resolved or not.

| Identifier | `match_type` | `confidence` | Notes |
|---|---|---|---|
| Asset id | `id` | `exact` | |
| IAM / other ARN | `arn` | `exact` or `high` | `exact` for the asset keyed by the whole ARN. `high` for the asset keyed by its resource id alone in the ARN's own account (an EC2 instance `i-...`, a security group `sg-...`), as the Assets search matches it; the whole ARN wins when both exist. An S3 ARN names no account: its bucket (the resource up to the first `/`) matches among buckets only. |
| STS assumed-role session ARN | `arn` | `exact` or `high` | Collapses to the role ARN (`normalized` shows it). A role under a path (`/service-role/`) has an id the session ARN cannot reproduce, so it also matches by role name within the same account (`high`). |
| EC2 instance id (`i-...`) | `instance_id` | `exact` | |
| Public IP | `ip` | `high` | |
| Private / loopback / link-local IP | `ip` | `medium` | Private ranges repeat across VPCs and accounts; expect several matches. |
| Hostname / DNS name | `dns` | `high` | Matches asset name, domain, or endpoint host. |
| Email | `email` | `high` | Human identities (Okta, Google Workspace) and service-account emails. |
| Kubernetes `namespace/name` | `k8s` | `medium` | Kubernetes assets only. |
| Bare name | `name` | `low` | Names are not unique. |

Identifier status is `resolved`, `unresolved` (a successful lookup found
nothing live), or `lookup_failed` (the lookup errored, so absence is not
proven; retry). Only live inventory resolves: dead pods and IaC declarations do
not.

## Per-asset context

For each resolved asset (at most 5 are expanded; the rest are listed in
`omitted_assets`): type, provider, account, region, `environment` (always
present: `prod`, `staging`, `dev` or `unknown`, classified as on the asset page,
with `environment_source` naming the evidence), `owner` with `owner_source`
(the owner the asset page shows, from tags, CODEOWNERS or the declaring repo:
`tag`, `codeowners`, `iac`, `none` when nobody owns it, or `unknown` when it
could not be resolved, which is never "unowned"), `risk_score`; direct internet exposure; attacker-direction blast
radius (count, counts by type, top reachable assets by risk); open findings (by
severity, must-fix with `must_fix_reason`, top by score); and, for identities,
whether privilege-escalation paths exist (`can_escalate`, CIEM technique ids).
A deterministic `summary` string is included per asset and for the whole
response.

### Known-ness

Every section has `known`. `known: false` plus `unavailable_reason` means the
section was not measured because its lookup failed, or, for `exposure`, because
internet exposure could not be established (the asset's type is not evaluated for
exposure, its collector could not grade it, or no completed correlation sweep
has covered it). Its other fields are zero values and are not evidence of safety. The `summary` says "unmeasured" for such
sections.

`exposure` carries `exposure_tier` when it is known: `confirmed` (an observed
open path), `possible` (configuration that permits exposure, such as an
internet-facing load balancer whose security groups, listeners and routes have
not been evaluated as a path) or `none` (a completed sweep covered the asset and
found no exposure). `exposed_to_internet` is true for `confirmed` and `possible`;
the `summary` says "possibly exposed to the internet (not confirmed)" for the
latter. Treat `blast_radius.count: 0` as meaningful only when
`known: true`.

### Bounds

At most 10 identifiers, 5 expanded assets, 5 matches per identifier, 5 entries
per top list, 10 asset types in `by_type`. `truncated: true` means something was
cut: a list, the blast-radius walk, or the findings count (counts are then lower
bounds). The findings `total`, `by_severity` and `known_exploited` count every open
finding on the asset, past the 200 fetched for `top` and `must_fix`, so they match
`investigate_resource`'s `findings_count`; they are lower bounds only when that count could
not be read. Neither counts a runtime alert (ADR 103): `runtime_alerts` counts those apart. `blast_radius.lower_bound: true` means the count is a floor even when
nothing was cut: the walk holds an AWS IAM role or user, whose data-plane access and
assume grants on roles outside the inventory are not modelled
(`lower_bound_reason` names this), and the `summary` says "blast radius at least N
assets". Free-text fields come from cloud data and are untrusted; over MCP the
whole result is fenced like every other tool.

## Example for a SIEM agent

MCP call:

```json
{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
 "params": {"name": "get_alert_context",
            "arguments": {"identifiers": [
              "arn:aws:sts::123456789012:assumed-role/deploy/i-0123456789abcdef0",
              "203.0.113.7",
              "alice@example.com"]}}}
```

The same through REST:

```sh
curl -sS -X POST "$GRAPH_URL/api/context/alert" \
  -H "Authorization: Bearer $GRAPH_API_KEY" -H "Content-Type: application/json" \
  -d '{"identifiers": ["203.0.113.7", "alice@example.com"]}'
```

Abridged response:

```json
{
  "summary": "2 of 2 identifiers resolved to 2 assets.",
  "truncated": false,
  "identifiers": [
    {"input": "203.0.113.7", "normalized": "203.0.113.7", "status": "resolved",
     "more_matches": false,
     "matches": [{"asset_id": "i-0123456789abcdef0", "match_type": "ip", "confidence": "high"}]}
  ],
  "assets": [
    {"asset": {"id": "i-0123456789abcdef0", "type": "ec2_instance", "environment": "prod", "risk_score": 71},
     "exposure": {"known": true, "exposed_to_internet": true, "exposure_tier": "confirmed"},
     "blast_radius": {"known": true, "count": 14, "by_type": {"rds_instance": 2}, "top_reachable": [], "risk_known": true, "truncated": false, "lower_bound": false},
     "findings": {"known": true, "total": 5, "by_severity": {"critical": 1, "high": 2}, "known_exploited": 0, "must_fix": [], "top": [], "truncated": false},
     "summary": "ec2_instance web-1 (aws, 123456789012, eu-west-1, env prod); risk score 71/100; directly exposed to the internet; blast radius 14 assets; 5 open findings (1 critical, 2 high)."}
  ],
  "omitted_assets": []
}
```

A reasonable triage loop: call `get_alert_context` with everything the alert
names; for each identifier that is `unresolved`, treat the entity as unknown to
Vulngraph rather than clean; for each `known: false` section, retry or fall back to
`investigate_resource` / `run_cypher`; use `must_fix` and `exposed_to_internet`
to prioritise. Pivot to `get_finding_context` for a specific finding.
