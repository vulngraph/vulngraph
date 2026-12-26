# Granting Vulngraph AWS Cost Explorer read access (`ce:GetCostAndUsage`)

Vulngraph's Cost surface collects daily spend per service and linked account
(`AmortizedCost`, without credits, refunds and tax) from **AWS Cost Explorer**
(`internal/collect/aws/costexplorer.go`, called about 30 minutes after the worker
starts and then every 6h by
the `cost_collect` job in `internal/jobs/cost_collect.go`) and stores it in
`cost_snapshots`. The job runs in the worker, as the same identity that assumes
each connector's `role_arn` for the sync, so the role's trust policy needs no
change for it; serve only reads the results.
Anomaly detection, and every dollar figure on the Cost page, is derived from
those rows.

This permission is **not** included in the read-only roles Vulngraph's setup
elsewhere in `docs/iam/` grants (`ViewOnlyAccess`/`SecurityAudit`-shaped roles
do not include Cost Explorer), so the Cost surface stays empty until it's
granted explicitly.

> Vulngraph never grants this itself: no code path grants IAM permissions to Vulngraph or
> anyone else. Its only IAM writes are human-approved key actions through the executor
> (disabling or deleting an AWS access key, disabling a GCP service-account key), run
> with the connector's separate execution role.
> Grant it through whatever IAM process your organization already uses.

## The grant

Cost Explorer is a **global, account-level** API — one region (`us-east-1`), no
resource ARNs, so the statement cannot be resource-scoped:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GraphCostExplorerRead",
      "Effect": "Allow",
      "Action": [
        "ce:GetCostAndUsage"
      ],
      "Resource": "*"
    }
  ]
}
```

Read-only and non-mutating. Add it to the role Vulngraph already assumes per account
(`GraphReadOnly`) via whatever mechanism provisions that role, as described in
[README.md](./README.md). No Vulngraph code, config, or connector
change is needed: the collect job already runs, it just gets denied until the
grant lands.

Two account-level prerequisites beyond IAM, both one-time:

1. **Cost Explorer must be enabled** in each payer account (first enablement can
   take up to 24h to backfill data). A never-enabled account answers with
   `DataUnavailableException`.
2. In an AWS Organization, member accounts see their own spend only if the payer
   has **"Linked account access to Cost Explorer"** turned on; otherwise collect
   only ever succeeds for the management account. A connector on the
   management account collects every member's spend (grouped by
   `LINKED_ACCOUNT`), so the grant there alone covers the organization. Spend
   is stored per AWS account, and an account read by both the management
   connector and its own counts once.

## How to tell whether it worked

The collect job never fails silently — every outcome is logged and counted:

- Metric `graph_cost_collect_total{outcome="permission_denied"}` (also
  `config_error`, `credential_error`, `api_error`, `empty`, `store_error`, `not_attempted`, `connector_list_error`,
  `no_aws_connectors`, `ok`), and `graph_cost_last_success_timestamp_seconds`
  per connector (`internal/obs/metrics.go`).
- Log line `cost collect: AWS denied Cost Explorer; grant the permission to the
  connector role or cost panels stay empty`, carrying `connector_id`,
  `account_id` and `required_permission`. It is logged only when Cost Explorer
  itself refused the call. If the connector's credentials could not be obtained
  or refreshed (the role does not trust the worker identity, an unreachable
  metadata endpoint), the worker log says so and the outcome is `credential_error`: granting the Cost Explorer
  permission does not fix that.
- API `GET /api/cost/status` — per-connector outcome of the last attempt (stored
  in `cost_collect_status`), stored row count, and the required permission string. The Cost page renders this verbatim, so a denial
  reads as a denial instead of "no cost anomalies".

After the grant lands, the next run (within 6h, or about 30 minutes after a worker
restart: a denied attempt is not billed, so it is not skipped as recent) should show
`outcome="ok"` and a rising `graph_cost_snapshot_rows_written_total`.

## Security usage queries

The [security spend rules](../capabilities.md#security-spend-anomalies) need region and usage
type, which the service query does not group by, so each collection that stored its service rows
makes up to two more `GetCostAndUsage` queries (`internal/collect/aws/costexplorer_usage.go`). They
need **no other permission**: `ce:GetCostAndUsage` allows any grouping and filter. Both are daily,
over the same 30 days, metrics `AmortizedCost` and `UsageQuantity`, without credits, refunds and tax,
grouped by `LINKED_ACCOUNT` and `USAGE_TYPE` (Cost Explorer allows two groupings), and filtered by
`SERVICE`:

| Query | `SERVICE` filter | Made |
|---|---|---|
| EC2 instance usage | `Amazon Elastic Compute Cloud - Compute` | every collection |
| Amazon Bedrock usage | every service name containing "Bedrock" the service query returned (Amazon Bedrock and the Marketplace-billed models, such as "Claude 3.5 Sonnet (Amazon Bedrock Edition)") | only when there is one, so an account with no Bedrock spend pays for no empty answer |

`ce:GetDimensionValues` is not used. The rows are stored in `cost_usage_snapshots` (Postgres,
migration 00062, kept 90 days) and each query's outcome in `cost_usage_status`, apart from the
service query's: when the usage query fails or is refused while the service query worked, the
Cost page's spend stands and the rules report that connector as unknown or `not enabled: missing
permission ce:GetCostAndUsage` instead of finding nothing. The worker logs `cost collect: spend
stored, but the security usage query did not answer` with the outcome.

**Extra cost.** AWS bills $0.01 per request, and each page of a paginated answer is a request. At
the usual four collections a day that is at least 120 more requests a month per connector for the
EC2 query (about $1.20) and 120 more for Bedrock where it is used, more for an organization connector
whose accounts and usage types fill several pages. Each query reads at most 10 pages
(`UsageMaxPages`), so the worst case is 2 queries × 10 pages × 4 collections a day × 30 days =
2,400 requests, **$24 a month per connector**. A query that would need more stores nothing and
records the outcome `truncated`: that connector's usage then reads as unknown, never as a partial
baseline shown as complete. `COST_COLLECT_DISABLED` stops these with the rest.

## Why this matters beyond the panel

Until this is granted for an account, **its billed spend is unknown**: the Cost
page lists the account as "not priced" with its collection outcome, counts it
apart from the priced accounts, and never adds it to the total as $0. Two parts
of the page need no billing permission and work regardless of this grant: the
idle-resource savings (`GET /api/cost/opportunities`, an estimate from the
inventory at list prices) and the billed resources at risk (findings joined to
cost-bearing asset types, `internal/app/finding/risk.go`). See
[The Cost page](../capabilities.md#the-cost-page) for what each figure means.

## Alerting on a denial

There is deliberately no standing `GraphCostExplorerDenied` rule in
`deploy/helm-chart/graph/alerts/rules.yaml` by default, because a permission
that was never granted would page forever with zero new information — exactly
the kind of noise that erodes trust in every other alert in that file (see
that file's own preamble on alert fatigue). `graph_cost_collect_total` keeps
recording throughout regardless (still visible on demand, and its two
siblings — `GraphCostCollectionDark` and `GraphCostCollectStoresNothing` —
still alert on it).

**If you want to page on this,** add a rule like the one below to the
`graph-cost-collection` group in `rules.yaml` — but only after granting the
permission is genuinely blocked on something outside your control (e.g.
waiting on a separate team), since the condition below is permanently true
until the grant actually lands:

```yaml
- alert: GraphCostExplorerDenied
  expr: |-
    sum by (namespace) (increase(graph_cost_collect_total{namespace="__NAMESPACE__", outcome="permission_denied"}[6h])) > 0
  for: 1h
  labels:
    severity: warning
  annotations:
    summary: "graph: AWS denied Cost Explorer — cost data cannot be collected"
    description: >-
      The connector role is missing ce:GetCostAndUsage (or the account has never
      enabled Cost Explorer). Every dollar figure on the Cost surface depends on
      it, and without this signal a denial renders as "no cost anomalies" —
      an empty panel that reads as good news. Grant it per
      docs/iam/cost-explorer-permission.md; no code change is needed.
```
