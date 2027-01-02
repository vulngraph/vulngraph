# Capabilities

What Vulngraph does, in detail, with the limits of each part. The
[README](../README.md) has the summary; [known limitations](known-limitations.md)
lists the gaps that cut across features. If this page and the code disagree, the
code wins.

## Asset graph

Collectors cover AWS most deeply, with narrower coverage of GCP, Azure, GitHub
and Kubernetes (the cluster the worker runs in, or an EKS cluster read from outside), plus Okta and Google Workspace identity. Oracle Cloud inventories buckets, Compute instances, Kubernetes Engine clusters, volumes, file systems, networking, Vault keys, IAM users and policies, and tenancy settings.
44 posture checks map to the CIS Oracle Cloud Infrastructure Foundations Benchmark 3.1.2
([posture checks](#posture-checks-and-ciem)), and the graph can show a possible primary IPv4
path to an instance through its VCN. Cloudflare inventories the DNS records of one zone or of every zone in an account, optionally Access applications with their
policies, and optionally Tunnels with their public-hostname rules, each hostname marked as covered by an Access application, uncovered or unknown; its DNS
records get the subdomain-takeover checks and its Access policies get three
posture checks, and a tunnel hostname with no Access application gets one candidate check.
Route 53 record names, alias targets and values are decoded from AWS's `\NNN` escapes (`\052` is
`*`), so takeover checks and matching read the real name, and the Assets list shows each DNS
record's type (A, AAAA, CNAME…) beside its name. Each set of a weighted, latency, geolocation,
failover or multivalue group is its own asset (its id ends in the set identifier).
The subdomain-takeover checks join every DNS record (Route 53, Cloud DNS, Cloudflare) to the
inventory: an A or AAAA record's public IP to the Elastic IPs and instance addresses that hold
it, and a CNAME or alias to an AWS load balancer, an S3 bucket (website, regional or global
endpoint) or a CloudFront distribution. A target that exists passes; a gone one (a released
Elastic IP, a deleted bucket, load balancer or distribution) is a finding. An IP no connected
account ever held, a record in a zone read only in part, and an unread inventory are unknown,
never passing. CNAMEs to other platforms are matched on the host name.
Inventory lands in ClickHouse, and a
correlation sweep turns it into a property graph of typed edges (`graphschema.EdgeTypes`:
`ExposedToInternet`, `CanAssume`, `DeploysTo`, `ConnectedViaSG`, …; package edges such as `RunsPackage`
are read from ClickHouse on demand and are not in Cypher). Internet
exposure is derived from observed network rules and public-access configuration, re-computed
every sweep. Risk propagates by BFS (attenuating by 0.7 × the edge type's
registry weight per hop, at most 4 hops and 20 nodes per walk, adding at most 30 points).

### Sync coverage and connector health

AWS and AWS organization connectors can opt in to `discover_eks` (off by default). Discovered EKS clusters get remote Kubernetes child connectors that reference the parent AWS connector rather than storing a copy of its credentials. Private endpoints need allowed CIDRs, network access and EKS access. A complete cluster listing can disable a child for a disappeared cluster; an incomplete listing cannot. [Setup](connecting.md#automatic-eks-discovery)

AWS syncs split into per-region and global scope jobs (up to six in flight per connector under a 45-minute run budget; [ADR 117](adr/117-per-scope-sync.md)), reading least-recently-read scopes first so an account too large for one run advances across successive syncs. IAM roles come from the paginated `GetAccountAuthorizationDetails` listing rather than per-role calls. Each region is probed first: a region whose endpoints the collector's network cannot reach is skipped in about 25 seconds and reported unread with the cause, rather than holding the budget. Large GitHub installations similarly split into 50-repository batches; a sync cut by its budget keeps what it read, reads least-recently-read repositories first next time, and is partial, not an error. Nothing a partial sync did not read is retired or closed for its absence.

A partial sync names what it did not read, where and why, in the connector's note, for example
`lambda not fully read (eu-west-1, us-east-1): throttled by AWS (ThrottlingException)`. Every
connector has one `health`, used by the connector chips, the AWS Organizations panel, Home,
`list_connectors` and `get_estate_overview`:

| Health | Means |
|---|---|
| `ok` | The last sync completed and left no note, and a sync succeeded within 24 hours |
| `in_progress` | Shown amber. The last sync finished partial only because a budget ran out: the collection time budget, the per-sweep SBOM read budget or GitHub's rate limit, or (AWS) regions the collector's network cannot reach. It read some parts in full, and every part it left unread (an unreachable region included) was read in full within 24 hours, so the next sync continues with the rest (for example `read 400 of 1000 repositories; the next sync continues with the rest`). `partial_cause` says `budget` or `unreachable`, and the connectors page lists when each part (region, repository) was last read in full |
| `partial` | Shown red. The last sync finished but its note names something no budget explains (a missing permission, a failed read, or a cause nobody classified), or three syncs in a row were partial; also a budget-limited sync that read nothing in full or left a part unread for over 24 hours (a region unreachable that long is noted "region X unreachable since …"), and an SBOM still in its retry delay after a failed read. When a budget alone cut a sync that read some parts in full and the parts behind are not unreachable regions, `partial_cause` is `backlog` and the Connectors page says the remaining parts are read over the next sweeps, least recently read first, rather than that they need a fix. A backlog needs the sync to read the head of its order: when the part read longest ago stays unread past 24 hours while newer parts are read (one repository too big for the budget), the connector stays `partial` with no cause and its note names that part and says further syncs will not read it |
| `stale` | No successful sync within 24 hours (of creation, for one that never succeeded) |
| `pending` | No sync has finished yet |
| `error` | The last sync failed, or two syncs in a row were interrupted |
| `interrupted` | Shown amber, "interrupted, retrying". A worker shutdown (a deploy or a restart) cut the last sync off. It is neither a success nor a failure: `last_success_at` stays where it was, the next sweep retries it, a second interruption in a row is `error`, and `stale` still outranks it |
| `disabled` | Turned off by an admin; counted in no other bucket |

For an `in_progress` or `partial` connector the Connectors page lists when each part (a region or a
repository) was last read in full, oldest first (`scope_reads` on `GET /api/connectors`), and says so
when that could not be loaded (`scope_reads_unknown`), never that nothing is behind.

The advice under a failed sync follows its error: check credentials and permissions only for a
refused credential or a missing permission, "interrupted, not refused" for a cancelled or timed-out
read, and otherwise sync again.

AWS cost data (the Cost page) is collected by the worker, as the identity the connector roles already
trust, about 30 minutes after the worker starts and then every 6 hours; each attempt's outcome is
stored and shown on the Cost page ([Cost Explorer permission](iam/cost-explorer-permission.md)).

### The Cost page

Every dollar on the Cost page says what kind of number it is. MCP `get_cost_summary` returns the
same figures from the same service calls.

| Section | Kind | Source | What it means |
|---|---|---|---|
| AWS spend, 30 days; per day; by service; by AWS account | **actual** | AWS Cost Explorer `GetCostAndUsage`, daily `AmortizedCost` grouped by service and linked account, USD (`GET /api/cost/summary`) | What AWS charged over the 30 days ending at the newest stored day: on-demand usage, usage a Savings Plan or Reserved Instance covers at its effective rate (the commitment's fees spread over its term), Support and other fees. Credits, refunds and tax are excluded. Each AWS account counts once: an organization's management account answers for every member, and a member read by its own connector too is not counted twice. A connector's newest day is provisional: AWS revises it for up to a day. |
| Last 7 days vs prior 7 | **actual** | the same rows | The last 7 complete days (ending the day before the earliest connector's newest day) against the 7 before. Shown only when the same set of AWS accounts reported on every one of the 14 days; otherwise "not comparable", with the reason, since a change in coverage is not a change in spend. |
| Idle spend you could save; the opportunity list | **estimated** | the inventory, resources seen in the last 48 hours, priced at AWS us-east-1 on-demand list prices (`GET /api/cost/opportunities`) | Orphaned and forgotten resources, per month (see the idle shapes below). Discounts, credits and other regions' rates are not applied. Each row has the evidence, the action, owner, environment, a link to the asset and the DNS records that still point at it. Vulngraph never deletes or releases anything itself. |
| Billed resources at risk | count | findings joined to billed resource types (`GET /api/findings/cost-at-risk`) | Resources of a billed type carrying a finding at or above the high band (61). No dollar figure: Cost Explorer reports spend per service, not per resource. |

Missing data is never $0. Every enabled AWS connector is counted; one with no stored spend is listed
as **not priced** with its collection outcome, and the headline counts it apart ("4 AWS accounts · 2
of 3 connectors reporting · 1 not priced"). A day no account reported is drawn as no data. An idle
resource whose price needs a fact that was not collected is **not priced**, with the reason. The savings total is
"unknown" when no figure can be given (no EBS volume or Elastic IP inventory seen in 48 hours, or
idle resources exist and none could be priced), and "≥ $X" when it can only be higher: some items are
not priced, idle resources last seen over 48 hours ago (counted, not listed), resources that could
not be assessed, a type not collected recently, or more than 500 idle resources (the 500 are shared
across the reasons).

The opportunity list stays usable at thousands of rows. Every idle resource has a category; today
all are **hygiene** (orphaned or forgotten resources, billed while nothing uses them), since
rightsizing needs utilisation data Vulngraph does not collect. The list opens as a group table
(by category, account, region, type or reason) with each group's resource count and estimated
saving, computed by the server over every matching resource, not the rows loaded so far. Clicking a
group narrows the list to it, and the active filters show as removable chips. Below the table, the
matching resources load 50 at a time ("Load more"), sorted by estimated monthly saving, largest or
smallest first; unpriced resources always come last. The header gives the matching count and total
beside the grand total. Both read "at least" or "≥" when they can only be higher: when the 500-row
read is truncated, or when a matching resource is unpriced, stale or of a type not collected
recently. Export CSV downloads every matching resource. MCP `get_cost_summary` takes the same
filters (`category`, `reason`, `account_id`, `region`, `type`, `dns_dangling`), `sort` and `group_by`, and returns
the same groups and totals.

#### Idle shapes

Each shape is a fact the collector read, never an inference from missing data. A price uses only
collected facts; where it would need one that is not collected, the row is **not priced** with the
reason, and a ceiling is never counted as an estimate.

| Reason | What the inventory shows | Price |
|---|---|---|
| `unattached_volume` | EBS volume in state `available` | GB × the type's GB-month price; provisioned IOPS and throughput are extra (a floor) |
| `unassociated_ip` | Elastic IP with no association and no network interface | $0.005 an hour × 730 |
| `orphaned_snapshot` | Completed EBS snapshot started over 90 days ago (`asset.SnapshotOrphanAge`) whose source volume is not in the inventory, that backs no AMI (`backs_ami`, from each AMI's block device mappings) and that AWS Backup or Data Lifecycle Manager did not make (`aws:backup:source-resource`, `aws:dlm:lifecycle-policy-id` tags) | Not priced: a snapshot bills the changed blocks it stores, which are not collected. The row shows the source volume's size and `volume_gb × $0.05`, stated as a ceiling |
| `unused_ami` | Available AMI the account owns that no instance in the inventory runs (`image_id`), in any connected account | Not priced: an AMI bills only through its backing snapshots. Launch templates and Auto Scaling groups do not record their image, so they are not checked, nor are accounts the AMI is shared with outside the inventory |
| `idle_load_balancer` | Active application or network load balancer with no listener, or whose listeners all forward to target groups with no registered target (`targets` read empty), and no listener answering with a fixed response or a redirect to another host (`listener_answers_directly`; a redirect to HTTPS on the same host does not count) | $0.0225 an hour × 730, the base charge; capacity units (LCU, NLCU) are extra (a floor) |
| `stopped_instance` | EC2 instance stopped over 30 days ago by its reported stop time (`asset.StoppedInstanceAge`, from `stopped_at`) and not in an Auto Scaling group (a warm pool stops instances on purpose). It may still be a deliberate standby, so the row says to ask the owner | Its root volume's storage, as for a volume; the data volumes attached to it are not collected (a floor). Not priced when the root device is not EBS or the root volume was not seen in 48 hours |

A shape that depends on another inventory decides only where that inventory was read. A snapshot is
judged only in an account and region with a volume seen in the last 48 hours, an AMI only where an
instance was, and a load balancer only when every listener and every target group it forwards to was
read. A snapshot is also unassessed when its region's AMI listing was not read (rows collected before
`backs_ami` existed stay unassessed until the next sync) or its source volume id is empty or
`vol-ffffffff` (a copy); an instance is unassessed when EC2 reported no parseable stop time; a
balancer collected before `listener_answers_directly` existed is unassessed until the next sync.
Anything else is counted as **unassessed** (`unassessed`), not listed, and makes the total a
floor. **Stale** applies the same rules to resources last seen over 48 hours ago. A load balancer with a listener that answers a fixed response or redirects to another host
serves without a target and is not idle. Target health is not collected, so a balancer whose targets are all unhealthy is not listed, and
a Classic Load Balancer (its registered instances are not collected) or a Gateway Load Balancer is not
assessed.

Not assessed:

- **Idle NAT gateways.** NAT gateways are not collected (route tables are read for routing facts
  only). Collecting them would need `ec2:DescribeNatGateways`, which the connector role's
  `SecurityAudit` policy already grants through `ec2:Describe*`.
- **ECR repositories without a lifecycle policy, and S3 lifecycle candidates.** The inventory records
  whether a repository has a lifecycle policy (`lifecycle_policy`) and a bucket's lifecycle rule
  count, but not image sizes or object sizes and ages, so it cannot show that anything is stored that
  should expire. The missing policies are posture findings, not priced waste.
- Spend by owner or environment (Cost Explorer is read per account and service, not per
  cost-allocation tag), and oversized resources (no utilisation data).

#### DNS that still points at an idle resource

An idle Elastic IP, load balancer or instance that a DNS record still resolves to is a dangling record
in waiting: release or delete the resource and the record points at an address or name someone else
can claim, a subdomain takeover. Each such row lists the records (`dns_records`: the record, its type,
the value that matched and a link to its asset page), from the `dns_points_to` edges correlation draws
when a record's value matches a live asset's public IP or DNS name, and the open subdomain-takeover
finding on the record with a link to it. The filter "DNS still points here" (`dns_dangling=true`, the
same argument in MCP) lists only those rows; "No record in the collected DNS zones points here"
(`dns_dangling=false`) lists the rest. That is all it can say: a record in a DNS zone or provider
Vulngraph does not collect is not seen.

The link is **unknown** (`dns_known: false`, with `dns_unknown_reason`), never "no records", when no DNS
record inventory was seen in 48 hours, no correlation sweep completed in 48 hours, the resource was
first seen after the last sweep, or the read failed. An unknown row matches neither `dns_dangling`
value, and a DNS-filtered total is then a floor.

The takeover check (`dns-cname-takeover-risk` and its wildcard, GCP and Cloudflare variants,
SEC-DNS-1.1) joins each record to the inventory and fires only once the target is gone. A record
that points at an idle resource which still exists therefore has no finding yet: releasing or
deleting the resource while the record remains is what opens the takeover, and the row says so.

Cost snapshots are kept for 90 days.

### Security spend anomalies

Spend can be the first sign of a compromise: stolen credentials used to run models on Amazon Bedrock
(LLMjacking), or to start instances that mine cryptocurrency. With each collection the worker also
reads EC2 instance usage and Bedrock usage by usage type (the same `ce:GetCostAndUsage` permission;
see [the queries and their cost](iam/cost-explorer-permission.md#security-usage-queries)), and the
rules below judge the newest `COST_SECURITY_EVAL_DAYS` days (default 2) of each AWS account against
the earlier days of the 30-day window. The region comes from the usage type's billing prefix
(`USE1-`, `EUC1-`, ...; an EC2 usage type with no prefix is us-east-1, as AWS documents); a prefix
Vulngraph does not know is an unknown region, never a guess.

| Rule | Threat | Fires when |
|---|---|---|
| `bedrock_no_baseline` | LLMjacking | Bedrock spend (Marketplace-billed models such as "Claude 3.5 Sonnet (Amazon Bedrock Edition)" included) in an account with no Bedrock spend in its baseline, or in a region where the account had none |
| `bedrock_spike` | LLMjacking | A region's Bedrock spend is `COST_SECURITY_SPIKE_MULTIPLE` (3) times its baseline daily mean or more |
| `bedrock_unusual_region` | LLMjacking | Bedrock spend in a region with no EC2 or Bedrock spend in any account before the evaluated days, and not in `COST_SECURITY_ALLOWED_REGIONS`; or under a usage-type prefix Vulngraph does not know and that no account had spend under before ("unknown region (prefix X)") |
| `ec2_spike` | cryptomining | A region's EC2 instance spend is 3 times its baseline daily mean or more |
| `ec2_new_instance_family` | cryptomining | An instance family of `COST_SECURITY_INSTANCE_CLASSES` (GPU, accelerated and large-memory: `p`, `g`, `inf`, `trn`, `dl`, `x`) the account never ran in its baseline |
| `ec2_new_large_instance_type` | cryptomining | A 16xlarge-or-larger or metal type of another class the account never ran |
| `ec2_unusual_region` | cryptomining | EC2 instance spend in a region (or unknown prefix) the organization had no spend in before, judged as for Bedrock |

"Used" regions are read from every stored usage row of every enabled AWS connector (90 days),
including accounts too new to judge. When some enabled connector's usage has never been read, the
unusual-region rules do not run and the report says so (`region_rules.status` `unknown`): a region
only that connector uses would otherwise read as unused.

Nothing under `COST_SECURITY_MIN_DAILY_USD` ($20) a day is reported. Each anomaly is a finding of
source `aws_cost_anomaly` on the account (Findings page, MCP `list_findings`), with its reason,
amount, baseline ("no baseline" when there was no spend), account, region, usage types and dates,
and stays open until a person resolves it; one resolved on the same day's evidence is not reopened.
When an open GuardDuty finding of the same kind (`CryptoCurrency:*` and `Impact:EC2/BitcoinDomainRequest*`
for mining; the IAM credential types and any naming Bedrock for LLMjacking) exists for the same account
and region and GuardDuty last updated it inside the window (GuardDuty's own `updatedAt`, stored as
`guardduty_updated_at`), the finding lists it, and the principal it names. A GuardDuty finding
stored before that time was recorded is listed apart as window unknown
(`related_guardduty_window_unknown`), never as in the window. Cost data names no principal of its
own: the finding says to look in CloudTrail.

`GET /api/cost/security-anomalies` (MCP `get_cost_security_anomalies`, and the Cost page) says how
far an empty list can be trusted: `evaluated` only when every enabled AWS connector was judged. A
connector whose usage was never read, whose usage query failed, or whose newest usage day is over
3 days old is `unknown`; one whose role Cost Explorer refused is `not enabled: missing permission
ce:GetCostAndUsage`; an account with fewer than `COST_SECURITY_MIN_BASELINE_DAYS` (7) days of history is
unknown, not judged.

Not covered: sustained high CPU on one instance. Cost Explorer reports spend per account and usage
type, not per-instance utilization; that sign would need CloudWatch per-instance metrics
(`cloudwatch:GetMetricData`).

## Network exposure evidence

GCE exposure matches each interface's network, destination address and IP family; omitted
source selectors in an ingress VPC firewall rule mean IPv4 world. Explicit source tags and
service accounts do not acquire that default. Numeric protocol aliases and ordered denies
are evaluated with destination applicability. Azure evaluates subnet and NIC NSGs for the
same private destination, source port and IP family, including observed ASG membership.
Unread rule lists, unsupported selectors and incomplete address evidence retain possible
exposure. Bounded evaluation also returns possible evidence when its work budget is exhausted.
EC2 public addressing and a world-open security group without route evidence remain possible.
For mixed-confidence exposure, `ports` describes the edge's grade and `possible_ports` retains
additional unconfirmed ports. Unmodeled non-transport protocol candidates remain possible.
The Assets list badges a row from the same fresh `exposed_to_internet` edges and rule as the asset
page (`exposure_tier` on `GET /api/assets` rows): **Internet-exposed** for `confirmed`, **Possibly
internet-exposed** for `possible`, each with a tooltip saying which. A public IP or a domain alone is
not an exposure claim, so an S3 bucket's domain earns no badge.

These decisions describe the observed configuration. AWS NACLs remain outside the
exposure calculation. GCE evaluates supported effective firewall policies in the
network-owning project and region, including Shared VPC. Classic firewall
configuration findings and same-project rule relationships have a narrower scope.
Narrow Allow source
ranges are not a general source-address reachability solver. See
[known limitations](known-limitations.md) before interpreting an absent path as isolation.

## Graph engine

An in-memory graph engine written in Go ([ADR 101](adr/101-native-graph-engine.md)) holds a
projection of the graph for multi-hop Cypher, in the worker process. Its Cypher dialect is read-only by construction (the parser has no write clauses).
Each correlate sweep re-reads the graph's load set from ClickHouse and rebuilds the
projection when that set's content digest changes (otherwise it refreshes scores and signals
in place); the worker writes a snapshot after each full rebuild, and mounting a volume for it
lets restarts warm-start. ClickHouse stays
the source of truth. Graph traversals (explore neighbours and seed matching) fall back to a ClickHouse BFS
if the engine is unavailable; raw Cypher, saved queries and NL-to-Cypher do not.

## Posture checks and CIEM

About 950 posture checks, mostly AWS (roughly AWS 470, GCP 130, Kubernetes 130, Azure 120,
Oracle Cloud 44, Cloudflare 6, GitHub 35, Google Workspace a handful, at time of writing). They cover CIS Benchmark controls and other common misconfigurations. Oracle Cloud checks map to the CIS Oracle Cloud Infrastructure Foundations Benchmark 3.1.2: IAM policies, user MFA and credential age, security lists and network security groups, Compute instance settings, Events notification rules, flow and bucket logs, Cloud Guard, Vault key rotation, customer-managed encryption keys, bucket versioning and compartment structure. Per-benchmark coverage is in
[`docs/cspm-coverage.md`](cspm-coverage.md). GitHub workflow lint reads the workflow files the connector already fetches and flags unpinned third-party actions, missing or `write-all` token permissions, `pull_request_target` checkouts of pull request code, expression injection into `run:` steps, `workflow_run` artifact downloads and self-hosted runners in public repositories, with higher severity when the workflow exchanges its OIDC token for a GitHub App token. Repository settings checks cover secret scanning, push protection, Dependabot alerts, deploy keys with write access and a missing security policy, each judged only when GitHub returned the setting. GitHub organization checks read the organization's two-factor requirement, base permission, Actions policy, default workflow token rights, Actions secret visibility and age, and its fine-grained personal access tokens (expiry, scope, use). They need optional organization permissions an organization owner approves, and nothing fires or closes on a setting the token could not read. There are also 68 documented CIEM
privilege-escalation techniques across AWS, GCP and Azure. AWS evaluation applies unconditional
explicit Deny statements, permission boundaries and SCPs, and Azure honours role NotActions.
Negated deny exceptions stay grouped within each statement. Trust analysis separates assumption
methods and distinguishes absent, false and true MFA context values. SCP grants are unioned
within each attachment level and intersected across the account/OU/root chain. Unreadable
restrictions remain uncertain candidate evidence. GCP IAM
deny policies and Azure deny assignments are not collected, so those paths can over-report too.
Detection is action-based: a technique fires when its actions are allowed on any resource, so
`iam:PassRole` on one harmless role counts the same as on `*` (the matched scopes are kept on the
result for triage), and an AWS Deny with a Condition is ignored. Expect raw path counts to
over-report; broad techniques such as `aws-privesc-15` (any `sts:AssumeRole`) are the noisiest.

GitHub Actions OIDC trust on AWS IAM roles is evaluated by four checks: `aws-iam-github-oidc-unscoped-subject`, `aws-iam-github-oidc-wildcard-repo`, `aws-iam-github-oidc-wildcard-ref` and `aws-iam-github-oidc-missing-aud`. Workflow enrichment uses graph evidence of privileged cloud identities and write-capable App tokens; public non-fork exploitable workflow paths can be `must_fix`, while private paths with privileged targets are elevated. Fork metadata prevents promoting an untrusted fork without a privileged target; trust-policy-backed paths can still count. Missing target or repository evidence remains unmeasured. Workflow and token-scope ownership can use the parent repository's path-matched `CODEOWNERS`. [GitHub investigation](guides/github-access.md#check-github-oidc-trust-in-aws)

Approximate AWS grants (including unevaluated conditions and unresolved policy variables) cannot establish
unrestricted admin authority for severity reduction. An explicit deny also prevents that
reduction, even when the engine cannot determine exactly how much authority it removes.

AWS boundary reads cover every collected role and user. Failed attachment or document reads
retain incomplete restriction evidence; partially read or malformed SCP sets do the same.
These inputs preserve candidate paths without proving admin authority. Known unconditional
denies still apply, but an incomplete cap's Allow intersection is skipped because missing
Allow documents could otherwise erase candidates. The collector's `admin` hint cannot override
the AWS evaluator's tier. Legacy principal assets without boundary completeness evidence remain
uncertain until recollected, unless they already contain a readable attached boundary. Legacy
SCP assets without typed organization and attachment-level evidence are also uncertain until
refreshed. Missing organization evidence cannot prove that SCPs do not apply. The selector
distinguishes observed standalone accounts, management accounts, member accounts, disabled SCP
policy types, and service-linked roles. Ordinary service and deployment roles are not exempt.
A same-sweep membership observation rejects contradictory older organization records.
Stored organization observations expire after 24 hours (one missed cycle at the scheduler's
12-hour maximum interval); this is a local evidence policy, not an AWS guarantee. Their
collection timestamp is persisted but excluded from semantic content hashing.
The resulting organization-coverage observation reaches CIEM, graph permissions, posture
checks and finding resolution; a raw collector admin hint cannot substitute for it. SCP and
boundary alternatives preserve every compatible action/resource overlap, independent of order.
These observations still do not model session policies, resource-control policies, every
resource policy or the resource compatibility needed by every escalation technique.

Azure RBAC candidates retain their ARM assignment scopes, assignment conditions and independent
permission blocks. Data-plane permissions are stored separately and do not grant ARM actions.
Scope comparisons respect resource hierarchy and identifier boundaries; management-group
ancestry is not inferred. These rules follow [Azure scope semantics](https://learn.microsoft.com/en-us/azure/role-based-access-control/scope-overview)
and the [control/data-plane separation](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions).
Assignment conditions remain unevaluated, and [deny assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/deny-assignments)
are not collected. Therefore even a subscription Owner assignment is an approximate permission
candidate and does not lower escalation severity on the premise of already proven admin access.
Legacy or partial Azure inventory cannot establish a clean CIEM evaluation or close findings;
refresh it to collect `role_grants_complete` evidence. Legacy exclusions cannot suppress ARM
candidates because their assignment grouping or control/data-plane origin was lost. Resource compatibility across
multi-action techniques, deny-assignment enforcement, group membership and Entra authorization
remain outside this ARM candidate model; it is not an Azure authorization simulator.

GCP IAM collection unions service-account grants from the project and its ancestors.
A condition is excluded as expired only when its entire expression is a supported timestamp
comparison; compound CEL expressions remain candidates. In particular, a
[limited IAM administrator](https://docs.cloud.google.com/iam/docs/setting-limits-on-granting-roles)
may hold `projects.setIamPolicy` while being allowed to grant only selected roles.
Because conditions and [GCP deny policies](https://docs.cloud.google.com/iam/docs/deny-access-change-permissions)
are not evaluated, neither an Owner label nor a set-IAM-policy permission lowers CIEM severity
as proof of unrestricted authority. Failed ancestry or role-definition reads retain known
candidates but mark the permission observation incomplete. Legacy inventory without explicit
`roles_complete` and `permissions_complete` evidence stays unknown until refreshed; it cannot
close dependent findings as fixed. Complete empty observations can still close findings.
These flags describe the collected hierarchy and role definitions, not a complete GCP
authorization model: resource-level bindings, group membership, principal access boundaries
and IAM deny policies are not resolved by this service-account permission union.
GCP candidates receive the `high` privilege tier rather than a claim of proven admin or
escalation to admin; a legacy collector `admin` hint cannot override that distinction.

Every AWS IAM role and user also carries an admin signal, `admin_known` and `is_admin`, on the
asset (the API, MCP `get_asset_context` and the asset page) and on the graph's `IamRole` nodes.
A user's group policies count: the collector reads each user's groups (`iam:ListGroupsForUser`)
and every group's attached and inline policies, and CIEM merges them into the user's own.
It is admin when an exact Allow of every action on every resource survives the permissions
boundary and the SCPs, and no Deny (identity, group, boundary or SCP) takes it away. An
unconditional Deny on every resource that covers `*`, `iam:*` or the IAM write and PassRole set
(`iam:Create*`, `iam:Put*Policy`, `iam:Attach*Policy`, `iam:PassRole`,
`iam:UpdateAssumeRolePolicy`), alone or together (Denies of `iam:PutRolePolicy`,
`iam:PutUserPolicy` and `iam:PutGroupPolicy` cover `iam:Put*Policy`), makes it known not admin,
and so does an unconditional "Deny every action but these" on every resource, which is an
allow-list. A narrower Deny (an SCP denying `organizations:LeaveOrganization` or CloudTrail
deletion, a region lock that exempts IAM, STS and Organizations) leaves the principal admin, and
the asset's `admin_denies` names it. The signal is unknown (`admin_known` false, never "not
admin") when an identity policy or a user's groups were not read, when an Allow of `*` on `*`
survives only as an approximation (a Condition, a NotAction, an unread boundary or unread SCPs)
or a grant is nearly as wide (`*:*`, `*` on `arn:*`), when the SCPs over a `*` grant were not
read, or when a privilege-relevant Deny is Condition-gated, limited to some resources (a
Resource list or a NotResource), or one of `sts:AssumeRole` or `organizations:*` alone. A
principal whose grants hold nothing as wide as `*` on `*` is known not admin even when its
boundary or SCPs were not read: those only ever narrow a grant. In a member account whose SCPs
the connector cannot read, a principal whose own, group and boundary policies grant admin, and
which only the unread SCPs keep unknown, carries `admin_unless_scp` true (the API and the graph's
`IamRole` nodes, where it is 1 only beside `admin_known = 0`). It is admin unconfirmed, never
admin: an admin question in Ask AI, `graph_query` or `run_cypher` answers with the known admins and
says, with the identity census's own numbers and reasons, how many roles and users are unconfirmed
admins (SCPs unread or an approximate grant) and how many have an admin status not yet established. The CIEM `admin` privilege tier
judges Denies by the same rule, Condition-gated ones included, so an AdministratorAccess role
under a guardrail Deny or a region lock is an admin source (no self-escalation findings, never
`can_escalate_to_admin`) and an admin target (a chain into it is a proven escalation). A
principal whose own policies were not read, or a user whose groups were not read, is never in
the admin tier, whatever its groups grant: its tier is unknown, like its admin signal.

A `can_escalate_to` edge the CIEM analysis no longer derives (its target's trust now refuses the
source, say) is retired on the next complete sweep, rather than lingering for the edge freshness
window. Retirement never runs on a partial sweep, so it never runs in a member account whose SCPs
are unread: there a refuted escalation edge still ages out with the freshness window. It also
never runs on a sweep missing an unreachable region, and never for the SSM escalations whose
targets come from the sweep's EC2 instances.

For GCS, the bucket's `inherited` public-access prevention setting is not itself a verdict.
The collector reads the nearest configured boolean policy in the project, folder and
organization hierarchy. Unconditional enforcement overrides retained public IAM bindings;
an explicit reset or a completely read hierarchy without a policy uses the constraint's
unenforced default. Conditional policies require bucket-tag evaluation and remain unknown,
as do unreadable or incomplete policy/ancestry responses. Unknown prevention produces neither
a missing-guardrail conclusion nor a public/private exposure verdict. Direct bucket enforcement
still establishes protection without ancestor reads. Required reads are in
[GCP permissions](iam/gcp-cspm-permissions.md).

**A trust in your own accounts is not a confused deputy.** `aws-iam-role-cross-account-no-external-id` skips a
trusted account the estate operates: one an enabled AWS connector reads, or a member of the organization
when the member list was read in full (`account_ownership`). Every other trusted account still fires,
named as a third party or of unknown ownership (`trusted_account_ownership`), and an account whose
ownership was not read never passes ([known limitations](known-limitations.md)).

**Stale evidence withholds a pass, never a failure.** Checks are evaluated across a cloud's
inventory, so one stale connector (no successful sync in 24 hours, never synced, or repeatedly
partial) makes its whole cloud's evidence stale: an unread account can hold the resource that fails
a control ([ADR 093](adr/093-requirement-level-compliance-frameworks.md)). A control that reads a
stale cloud cannot pass; with no failing finding it is partial or not assessed, and one failing on a
live finding stays failing. The Posture scope summary and each cloud in `GET /api/compliance` name
the connectors behind it and why (`stale_connectors`, or a cloud-level `stale_reason`).

**The Posture page leads with what fails and what to fix.** A scope summary says which clouds are
assessed, which are stale and why, and which clouds the catalogue covers but nothing connects.
Failing controls come first, ranked by the worst severity their failing checks' findings were graded
at and then by how many resources fail. Each lists its failing checks with the check's fix, how its
findings were graded (`graded`: counts by graded severity and score band, the findings not scored
yet, and the worst grade; the check's catalog default is `catalog_severity`, labelled as such and
never shown as a grade), the distinct live resources it fails on (`failing_checks`, `failing_resources`, read under the same definition of open as the
state; null, shown as "resources unknown", when the findings name no resource) and a link to that
check's findings. Controls that cannot be assessed yet are grouped apart, each with the reason its
checks give (`unassessed_checks[].reason`) and what unblocks it; a check missing evidence names the
assets that lack it (`assets`, and up to 10 `asset_ids`). An asset row whose connector's latest
sync completed in full and did not see it (last seen more than 30 hours, the 24-hour stale window plus the
6-hour restamp interval, before that sync) is a deleted resource, not inventory, and never holds a
control back. A partial sync skipped scopes, so after one no row is dropped, and a row in a region the sync leaves out (excluded by an admin, or unreachable) is never dropped either: that sync never read it. A control whose every check reads a cloud with no connector and no inventory is
`out_of_scope`, counted apart (`out_of_scope`) and listed collapsed at the bottom; it is never a pass
and never a gap. Framework tags (CIS, SOC2, PCI-DSS, HIPAA) filter the page and show coverage
counts, not a score; a framework with no control in scope is not offered. PCI-DSS and HIPAA apply
only where the estate holds cardholder data or protected health information, so they are reported
only when `COMPLIANCE_FRAMEWORKS` names them ([configuration](configuration.md)). Unattached Elastic
IPs (`aws-eip-unassociated`) are cost hygiene, not posture: the finding stays on the Findings page and
counts toward no control.

**Drilling into a control.** Expanding a failing check lists its failing resources, most urgent
first and a page at a time (`GET /api/compliance/controls/{id}/resources?check_id=…`; MCP
`get_compliance` with `control` and `check_id`). Each resource shows its name (linked to the asset),
type, account, region and environment; why it fails, from the finding's own facts and the inventory
values the check judged (`ingress: tcp/22 from 0.0.0.0/0`, `scheme: internet-facing`,
`visibility: public`); the check's fix and where it goes (a repository when a code location is
known, else the console account and region); the resolved owner and its confidence; severity, score,
band and must-fix class; and a link to the finding. The list holds what the control's state counts,
so an IaC declaration or a resource verified gone is not listed. A control that cannot be assessed
says, per check, what is missing: no asset of the type, the evidence keys a live asset lacks, or a
stale cloud, whose connectors carry their last sync note (for example "bedrock agentcore service not
fully read (il-central-1): access denied").

**Intended exceptions.** Some failing resources are failing by design: an ingress load balancer is
internet-facing (CIS-AWS-5.3), an open-source repository is public (CIS-GH-1.1). A signed-in admin can
mark such a resource **intended** for that one check of that one control from its failing-resource
row, with a reason and an expiry of at most a year (`POST /api/compliance/exceptions` with
`control_id`, `check_id` and `resource_id`; an API key gets 403). Until it expires that check does not
fail the control on that resource, and the control passes once nothing else fails it and its checks
read the live estate; a stale cloud still withholds the pass, and the same resource failing another
check of the control still fails it. The control lists its exceptions ("2 resources intended, expires
…", `exceptions` and `intended_resources`; each failing check's `resources` leaves them out and
`intended` counts them). Only a resource the check fails on now can be marked, nothing marks one
automatically, a finding that names no resource is never covered, and re-marking keeps who first
marked it. Who made an exception is shown to signed-in sessions only. The finding itself is untouched, and finding suppressions are a separate decision:
suppressing a finding skips its alert and decision but never changes a control. Framework requirements
(NIST) do not read exceptions. The Framework requirements section below opens collapsed with each
framework's counts; expanding it reads the picked framework a page at a time, failing first
(`GET /api/compliance/frameworks/{id}?limit=50&order=failing_first`, then `cursor`). Each mark and revoke is audited (`compliance.exception_create`,
`compliance.exception_revoke`).

## Vulnerabilities and supply chain

VM package CVEs come from AWS SSM Inventory and GCP OS
Config, matched against OSV, KEV and EPSS. GitHub SBOMs become package nodes. `depends_on` means
a package is in the SBOM; `runs_package` means it is running on a workload. Container images are
pulled and scanned for their OS and language packages (`IMAGE_SCAN_DISABLED` turns that off). A VM
with no SSM or OS Config inventory can get one from its disk (below).

Images with a valid OCI manifest or index `org.opencontainers.image.revision` annotation or a full 40-character commit SHA tag are also matched against OSV `GIT` commit advisories; inherited config labels do not establish the application revision. FIRST CVSS v4.0 base scores are evaluated for advisories carrying a v4 vector. The resulting `image_commit` findings are scored and classified using the image's running workloads. Complete, verified image extractions can be cached by digest and extraction fingerprint; subsequent advisory scans still query the advisory source.

### Tracing a package to its image and repository

One package asset is shared by every image that ships it, so the package has no single location. Its
page shows **Installed in**: each container image that carries it (repository and tag, short digest,
account and region), whether any workload runs that image or it only sits in a registry, and the
repository an ownership edge links to the image (`provenance` says how):

- **`build_push` / `compose_build`** (medium confidence): a workflow or Compose build in the repository builds and pushes the image.
- **`tag_commit`**: the image's tag (a bare commit prefix, `sha-<prefix>`, or a commit after a version or branch name such as `2.0.0-c0ffee1`, `v1.2.3-4-gabc1234` or `main-abc1234`) resolves to exactly one commit in one repository of the installation, committed before the push (low confidence for a 7–9 character prefix, medium from 10 or when `org.opencontainers.image.source` / `.revision` agrees).
- **`oci_revision`** (low confidence, medium when corroborated by `tag` or a build file): a plain version tag whose manifest annotations name its source repository and revision, verified via GitHub commit search before the push.

An OCI source annotation is never trusted unverified: whoever built the image sets it and a config label can come from the base image, so an unverified label is shown only in the owner reason. A tag prefix that matches two commits, a commit outside the installation, or commits from two GitHub connectors links nothing. Each GitHub connector checks at most 20 such tags per sweep, none while its repository listing is partial, and records no miss for an image pushed in the last six hours.

An image with no linked repository reads "unknown" with the reason per GitHub connector (repositories read vs unread, tag commit check, OCI label, or unscanned image). Lists cut at their limit show counts as lower bounds. One row is one image digest. The same read is `GET /api/assets/{id}/locations`, and MCP `get_asset_context` returns it as `locations`.

### The Assets page

The Assets page opens on **Cloud & infrastructure**, the deployed resources, and has a tab per kind,
each defined on the page: **Code** (repositories and workflows), **Software** (packages and the
container images that ship them) and **Identities** (roles, users, service accounts, SSO groups and
permission sets, app installations and tokens). The inventory filters apply in every sort. Riskiest,
most findings and the finding filters (KEV, must-fix, risk band) are cut from the estate-wide top
2,000 resources with open findings, and the page says so.

- **One search box**, matched on the server by shape: a name or id, an ARN or AWS id (`i-…`), an IP
  address (private or public, Elastic IPs included), a CIDR such as `10.1.0.0/16` (assets with an
  address in the range, through an address index), a DNS name or URL, an image digest or `repo:tag`, a
  package `name@version` or a repository `org/name`. Each hit says what it matched, for example
  "matched private IP 10.1.2.3 in 10.1.0.0/16".
- **Filters** with estate-wide counts: kind, type, provider, account (by name and id, several at
  once), region, owner (as tagged), environment, internet exposure, KEV, must-fix, risk band, tags
  (`key=value` or a key, with autocomplete from the real keys and values), seen within, and for
  software running yes/no/unknown. Environment, running and the finding filters have no count,
  because each is decided per asset.
- **Sorts**: riskiest (worst finding first), most findings, name and last seen. The ranked sorts
  and the finding filters cover the 2,000 riskiest resources with open findings; when more match,
  the page shows those 2,000 and says the ranking stopped there. The riskiest sort then lists the other
  matching assets by the risk score each shows, highest first, the assets with no score at all last,
  for up to 10,000 more and then says it stopped; a page cursor taken before a correlation sweep re-published the scores, or the
  ranking changed, asks to start again rather than skip or repeat assets.
- **Each row explains itself**: the risk as the worst finding's score (the Risk header's tooltip
  says so once), the open finding count and distinct CVEs in their own **Findings** column,
  **Why** (the worst finding's title and CVE, KEV, the must-fix class and its evidence, such as
  "internet-reachable · KEV · blast 42"), the owner and where it came from (tag, CODEOWNERS or the
  declaring repository, never one whose file merely mentions the asset, such as a detection rule quoting
  a role's ARN; owners are lower-cased, a team handle `@org/team` is the team and an email is
  its local part, so a person tagged `owner=jane.doe` and `owner=Jane.Doe@example.com` is one owner), the environment and its source (a tag, the namespace, or the
  [connector's declaration](connecting.md#declare-an-environment)), the account by name where one is known, the region and the
  exposure. A part that could not be read says unknown, never zero or none.
- **A package says where it lives**: "In 3 images · 1 host · 0 repos", running yes, no or unknown with
  the reason (installed on a host, whose processes are not collected; only a repository dependency; a
  workload-inventory gap), and its top locations as links. Running is no only when every location is
  an image no workload runs and the workload inventory is complete. Binary packages built from one
  source package at one version (openssl, libssl3t64 and openssl-provider-legacy) are one expandable
  row, with their findings counted once per CVE.
- **The URL holds the whole view**, so a filtered view is shareable, and **Export CSV** exports every
  row the view matches (up to 5,000), not just the loaded page.

The same list is `GET /api/assets` (its counts `GET /api/assets/facets`) and the MCP `list_assets`
tool, which takes the same search and filters: "assets with an IP in 10.1.0.0/16 in account X tagged
team=payments" is one call. MCP `get_asset_context` carries the row's install summary as `installed_in`.

### Findings on an image's or host's packages

Findings are keyed to the shared package asset, so a container image's or VM's own findings never include the
vulnerable packages it runs. Its page shows **Findings on its packages**: the open findings on the packages with a
fresh `runs_package` edge from it (total, counts by severity, how many are known-exploited, the highest score and
the top findings with package, version and fixed version). A package list cut at 2000 packages says so. A VM with
no recorded package inventory or on an OS no advisory feed covers, and an image with no recorded packages or an open
coverage finding (some of its packages were not matched), read "unknown" when nothing was found, never "0 findings". The same
read is `GET /api/assets/{id}/package-findings`; MCP `get_asset_context` returns it as `package_findings` and
`investigate_resource` says "N findings on its packages (K KEV)".

### VM disk scanning

Disk scanning reads a VM's boot disk from a cloud snapshot, finds its OS package database
(dpkg, apk, rpm) and uses the package list the same way as an SSM or OS Config one. Nothing is
installed in the VM. It is **off by default and opt-in per connector**: the `DISK_SCAN_ENABLED`
switch makes the jobs exist, and then an admin signed in as a person turns it on for each AWS or
Azure connector on the Connectors page (`PUT /api/connectors/{id}/disk-scan`, never an API key or
MCP) by typing a sentence that names the cost and the permissions. That is the standing approval
and is audited as `connector.disk_scan_change`.

- **`existing_snapshots`** reads snapshots you already have, with a read-only snapshot grant.
  Nothing is written to your account on AWS; on Azure it needs the dedicated disk-scan principal with a
  read-only role, which requests a short-lived read SAS on each snapshot and never creates or deletes one.
- **`create_snapshots`** also creates a tagged snapshot of the volume, reads it and deletes it, using
  a separate dedicated role that can do nothing else. Snapshots live 6 hours at most (a sweeper
  deletes any tagged one past that, even without a database record); by default 2 snapshots are
  alive at once and 50 are created a day.
- **Bring your own agent** keeps snapshot permissions out of Vulngraph: your scanner submits the
  package list ([bring your own agent](iam/byoa-inventory.md)).

With the demo connector, disk scanning reads a bundled disk image with the same scanner and pipeline used for cloud snapshots; no cloud snapshot is read. Setting `DISK_SCAN_ENABLED` and opting the demo connector in
(existing snapshots only) gives the web server a readable Debian disk and the batch worker an encrypted one that
reads as a gap; see [examples](examples.md#disk-scan-results).

Per-cloud grants: [AWS](iam/disk-scan-aws.md), [Azure](iam/disk-scan-azure.md). GCP can only be
set to `existing_snapshots`, and nothing reads GCP disks yet.

A VM's disk-scan state is `scanned`, `not_enabled` or `none` (shown on the asset page, in
`GET /api/assets/{id}/disk-scan` and in MCP `get_disk_scan_status`). **`not_enabled` means the
connector has not opted in, so the disk was not read.** `none` means it is enabled but no readable disk produced a
package list. Both are unknown, never "no vulnerabilities", and each volume that was not read
carries a gap (`no_snapshot_available`, `snapshot_pending`, `encrypted_no_key`, `unsupported_fs`,
`unsupported_partition`, `read_error`, `over_cap`, `permission_denied`, `stale`). A result older
than 7 days is `stale`. Vulnerabilities are matched by the same
`refresh_vm_vuln` job as any other VM inventory.

What it reads: Linux boot volumes on ext2/3/4 or XFS, under an MBR or GPT partition table, and only
the package databases and OS release files; the filesystem readers are Vulngraph's own, written
for untrusted input. Limits are in [known limitations](known-limitations.md) and the risks in
[threats 17 to 19](threat-model.md).

**Verify it.** After an admin opts a connector in and a scan has run, open the VM's asset page and read
the Disk scan panel, or call `GET /api/assets/{id}/disk-scan`, or ask an MCP client for
`get_disk_scan_status` with the asset id (without an id it lists the latest runs). `scanned` means a
package database was read from the boot disk: the volume shows `inventory_known: true`, the package count, the
snapshot it came from and when it was captured, and the VM's vulnerabilities come from those packages.
`not_enabled` means the connector has not opted in. `none` means it is enabled and the disk produced no package list;
the volume's `gap` says why. Neither of the last two says the VM is clean. To check the whole path without a
cloud account, run the end-to-end tests. They read a disk image whose ext4 filesystem a real `mke2fs` wrote
(`internal/collect/demo/disk/build-debian12-disk.sh` regenerates it) through the same
snapshot-reading interface the cloud readers implement, then run the real scanner, the volume job, the
sync stamp, the OSV job and the `refresh_vm_vuln` job, and assert the stored packages, the `scanned` state and a fleet finding for the
vulnerable package. A second case feeds an encrypted disk and an unsupported filesystem and asserts state
`none` with `encrypted_no_key` or `unsupported_fs`, and no findings. The advisory database is a fixture, so the
tests need no network.

```sh
go test ./internal/scanner/diskscan/ ./internal/jobs/ -run 'RealMke2fs|UnreadableDisks|DiskScanImageEndToEnd'
# the same path with results stored in Postgres (TEST_DATABASE_URL set, migrations applied)
go test -tags=integration ./internal/jobs/ -run 'DiskScanImageEndToEnd_Postgres'
```

## Prioritisation

Each finding is enriched into a 0–100 contextual score from blast radius,
KEV/EPSS and graph signals. Findings also get a structural "safe to fix" class and an
evidence-backed "must fix" class (including internet-reachable exploitable paths, active compromise,
privileged CI-to-cloud paths and non-test-mode credentials leaked in public repositories). Vulngraph does not test leaked keys
itself: a key is called live only when GitHub's secret-scanning validity check reports it
`active`; with no verdict the reason says "validity unknown", and the key is still treated as
urgent rather than safe.
"Safe to fix" (and so the Findings Quick wins tab) needs positive evidence on every axis: the resource
was seen in the last seven days, nothing in the graph depends on it, its tags classify it as
non-production, and the reach walk measured no internet path to it.
"Nothing depends on it" is a measurement only for a type whose dependents the graph models in full
(a role, a Kubernetes workload, a secret, a package). A security group's members,
an instance's DNS records, an ingress's or an image's runners are only partly modelled (a VPC endpoint
in the group, a load balancer target group, an image-packaged Lambda have no edge). So is what points
at a load balancer or a public address: DNS outside the connected zones, a CloudFront or other CDN
origin, a Global Accelerator endpoint, a Kubernetes ingress hostname or a client holding the address
has no edge, and the dependents line names that gap. For those types
a count of dependents is a floor, shown as "at least N", and 0 is unknown. For a type nothing models
(a bucket, an IAM user) dependents are unknown. Neither is ever graded safe on a 0: it is "verify first". An unknown environment or
reach is "verify first", never safe. Exposure checks, and findings on identities (the root
user, IAM users and roles, service accounts), never qualify; an IAM role used in the last 90
days is risky. The finding page shows the same class as the list. A routine (not urgent)
verdict on a resource with observed public access says so in its reason and badge, because
the must-fix class weighs exploitability, not exposure.
An unknown internet-hop count is kept as unknown rather than scored as 0-hop.
Familiar role names (managed roles, deployment roles and default service accounts) never
suppress escalation findings. An observed absence of a modeled internet path remains a
bounded scoring heuristic, not proof of safety or absence of other entry points; unavailable
reachability adds no negative factor.

The must-fix class (`must_fix_class`, [ADR 044](adr/044-must-fix-prioritization.md)) is separate from
the score band: a finding can score in the top band and not be `must_fix`, or be `must_fix` with a
lower score. Home's top-band card counts the top score band and says it is not the Urgent set;
Home's Urgent card and the Findings **Urgent** tab count and list `must_fix`. An empty tab says only that no finding is currently urgent, counts the
findings with no class (never enriched, or classified fail-open on missing evidence; such a finding's
reason always starts "unknown:" and names what was missing, for example that no lineage resolves where
the package runs or that not every place it runs was read) and the
elevated ones (linking the elevated set), and says that is not evidence that nothing is reachable or exploitable
(`by_must_fix_class` in `GET /api/findings/summary`, whose `unknown` key `must_fix_class=unknown` lists;
an empty `must_fix_class=` is a 400). A finding with no class and no stored reason, enriched before
the classifier named its unknowns, says so. `stale_logic` in the summary counts the findings still
serving a verdict computed under an older enrichment logic version; a re-enrichment pass is not
complete while any remain. A link into Findings that names a filter
(a Home signal, Drift, Decisions, Posture) opens the **All** view, so the finding it points at is
never hidden behind a pre-filtered tab; All is also the default when Urgent is empty.

| Class | Shown as | Means |
|---|---|---|
| `must_fix` | Urgent | An internet-reachable attack path that is exploitable (known-exploited, an active threat or a proven privilege escalation) with a blast radius of 5 or more on a resource that still exists; an observed active compromise; a non-test credential leaked in a public repository that GitHub has not reported revoked; an exploitable public non-fork workflow with a privileged credential path; or unscoped GitHub OIDC trust on a privileged role or with measured broad blast radius. |
| `elevated` | Elevated | High-signal, but not every condition is known to hold. A known-exploited package whose deployment is unresolved is `elevated` with the unknown named, never blank. |
| `unproven` | Unproven | A privilege-escalation path whose escalation was not measured (an assume chain whose target's privilege or trust was not read). Ranked below `elevated`, never promoted on reach or blast radius; only a known-exploited CVE or an active threat lifts it. Not a verdict that there is no escalation. |
| `contained` | Contained | A measured absence of internet reach, or a leaked credential known not to work (a test-mode key, or one GitHub reports inactive). Reach needs positive evidence: a full exposure sweep within the 48-hour edge freshness window and no exposure claim in the resource's own metadata that no edge draws. The graph serves "not reached" only while the sweep behind its build is inside that window. A vulnerable package also needs runtime proof (below). Without that evidence the reach is unknown, never contained. |
| `controlled` | Controlled | An observed compensating control gates a privilege-escalation path: a role whose assumption requires MFA or enters through a non-admin SSO permission set, or an inactive or MFA-gated user with no access key. Never applied to a known-exploited or active-threat finding. |
| `routine` | Not urgent | No exploitability evidence (no KEV, no privilege-escalation path). It does not mean "not exploitable". A threat detection is never `routine`, and neither is the account root user without MFA (`aws-iam-root-no-mfa`), which is at least `elevated`. |

An assume-chain privilege escalation (`aws-privesc-15`, `-16`) carries an `escalation` verdict of
`proven` or `unknown`: it is proven when a role it reaches is known to be admin and, for
`sts:AssumeRole`, that role's trust admits the principal without a condition. It is refuted, and
raises no finding, when every role it reaches was read, sits in the principal's own account, has no
escalation path of its own and grants nothing the principal does not already hold (or, for
`sts:AssumeRole`, its trust refuses the principal); a pattern grant also needs the account's roles to
have been listed in full that sweep (`role_listing_complete`). An unknown path names what was not
measured in `escalation_detail` (a grant over accounts whose roles were not listed in full, a role not
read, a role in another account, a role that can escalate further, a role granting more), and is classed
`unproven`, never promoted to `must_fix` and never demoted to `routine` for being unknown. An
unproven path adds at most 40 to its principal's graph score, below any proven path, so the
Identity page's "score ≥ 70" preset is not filled by unread targets. Every privilege-escalation
finding names the policy statements that grant it (`granted_by`), and the Findings clusters group a
check per grant, with `escalation_proven` and `escalation_unknown` counted apart: one managed policy
attached to thousands of roles is one row to fix. A principal whose own
identity policies already allow every action on every resource raises no privilege-escalation finding
inside its account: its techniques there reach nothing it does not hold, and service control policies
bind every principal of its account alike. Its assume chains into other or unlisted accounts are still
reported.

**Blast radius is measured or says why not.** Every view (the asset and finding pages, the finding,
asset and alert context, `investigate_resource`, the score's blast factor and the must-fix blast axis)
walks the same attacker edges to the seed's own depth (2 hops, or 3 for a Kubernetes pod or workload)
and never counts sentinel nodes. The blast radius is unmeasured with a reason, never 0, when the graph
does not walk the seed's type (a package, a subnet, an account, a policy, a bucket, a secret and the
other sinks), when the walk reaches only sentinels, or when no current correlation sweep covers the
asset: a full sweep must have completed within the 48-hour edge freshness window, after the asset was
first seen. A privilege escalation whose blast radius is unmeasured for that last reason is `elevated`,
not `routine`. Reaching nothing at all is still a measured 0.
A Kubernetes workload controller (a Deployment, StatefulSet, DaemonSet or Job) has no identity of its
own: on every view its blast radius is what its pods reach, the pods themselves not counted, and a
workload with no pod in the inventory is unmeasured, never 0. A repository whose file only mentions
an identity (a `mentioned_in` edge) is never a step in a blast radius or an attack path, and never
the identity's owner or fix location; only a declaration (`defined_in`) is.

An AWS IAM role's or user's blast radius is a lower bound: the graph draws its secret access,
`can_assume` onto inventoried roles and `can_escalate_to`, but not the data-plane access its
identity policies grant or assume grants on roles outside the inventory. Any walk that holds such
an identity (the role itself, or a workload that executes as it) is shown as "at least N" with what
is not modelled (`lower_bound` and `lower_bound_reason` in REST, `blast_radius_lower_bound` over
MCP and in the decision webhook). Must-fix treats a floor under its 5-asset threshold as unknown,
not small, so a privilege escalation on it is `elevated`, not `routine`. An isolate or destroy plan
on such a floor gets a verification concern and goes to a person. A GitHub workflow with a job
on a self-hosted runner, or whose runners were not read, is a floor for the same reason: the
runner's host, network and credentials are not modelled, so such a workflow that reaches nothing
else reads "at least 0", never "reaches no other asset". A workflow whose every job runs on a
GitHub-hosted runner is an exact count. An ECS service's `runs_image` edge to an image its latest sweep did
not re-read is not counted as reach by either walk (the graph engine and the ClickHouse fallback),
and the reason says so beside any identity gap. See [known limitations](known-limitations.md).

**An asset's risk is its findings.** The Assets page, asset detail and the investigation summary show
the asset's risk as its worst open finding score (`max_score`), named as the worst finding's score
beside the open finding count (on the Assets list, in the Risk header and a Findings column), with `risk_known` false when that rollup could not be read. A container image's
findings sit on the packages it ships, so its own rollup counts none of them: the single-asset read
(and `get_asset_context`) rolls its package findings in (`risk_includes_packages`), and a list row,
which reads no package rollup, serves an image's risk as unmeasured with `risk_unknown_reason`, never
as a known 0. An asset whose open findings are all unscored (never enriched) is unmeasured too,
with its own `risk_unknown_reason`, never risk 0. While `risk_known` is false, `finding_count`,
`max_score` and `risk_band` are sent as 0 and empty and mean nothing. A ranking names the types it
cannot place (`rank_unranked_types`), and the `risk_band` filter never selects an image. The graph's base score (80 for an open critical finding, 60 for high, a CIEM
privilege-escalation score, otherwise 0) is served apart as `graph_base_score` and is not the asset's
risk.

A vulnerable package has a deploy state: `deployed` (a fresh `runs_image` workload edge, a VM
inventory or a repository deployment shows something running it), `absent` or `unknown`. `absent`
means absent from every inventoried runtime: no workload runs the package, at least one inventory
source exists (an ECS cluster whose images and standalone tasks were read, a Kubernetes connector
or a Cloud Run service), and no unread runtime exists. EKS, GKE and OKE clusters with no
Kubernetes connector, AKS clusters and image-packaged Lambda functions are unread (see
[known limitations](known-limitations.md)). Images are pullable from any account, so coverage is
estate-wide. A package in a container image with no workload found and an unread runtime is
`unknown`, which adds 10 points (a critical package reaches the pipeline band instead of staying
in monitor). Proven absent adds nothing, and a package with no image lineage keeps the scoring it
had. Moving packages into the pipeline band means one more reasoning job per finding each time the
sweep re-queues it and more entries in Quick wins, so a first estate with many unread runtimes
sees both rise; connecting a Kubernetes connector to each cluster brings them down. A
known-exploited (KEV) package floors to the page band when deployed or unknown, and to the high
band only when absent. Vulngraph trusts a distribution's rating of its own build: a KEV CVE that
the distribution's tracker rates `unimportant` or `negligible` is held in the high band, below
page, whatever else it scores. Debian and Ubuntu rate source packages, so the rating covers every
binary package built from that source (an OpenSSH CVE rated for `openssh` also covers
`openssh-client`). The finding stays open and `elevated`, never `routine` and never resolved, and
its must-fix reason names the distribution and the rated package ("KEV, but Debian rates it
unimportant for source package openssh"). A plain KEV CVE, or one that is only DISPUTED, still pages. The finding context reports `deploy_state`, the workloads running the
package and the strongest exposure tier among them, and says why a state is unknown. The coverage
report counts managed clusters against Kubernetes clusters with a workload inventory.

A vulnerable package is `contained` only when every place it runs and every deploy path it could
take was read: it is `deployed` (an image no workload runs is unknown, not contained), its walk was
not cut short, every container runtime has a workload inventory when it ships in an image, its
runtime lineage found no internet path, and every readable repository SBOM was read. A distro
package (`apk`, `deb`, `rpm`, `alpm`) ships only through the images and hosts that run it, so it
can be `contained` on its runtime lineage alone, and the reason says so. Any other package with
SBOMs unread has no class (unknown); a known-exploited one stays `elevated`
([ADR 044](adr/044-must-fix-prioritization.md)).

## Scanning

Vulngraph analyzes container images and package inventories and supports opt-in
VM disk inventory. Active external probing, Nuclei templates, scan profiles and
the generic scan-import API have been retired. Historical findings remain
available. Use the scoped package-inventory API for external VM inventory.

## IaC

Terraform, Kubernetes manifests and Dockerfiles on the default branch of connected GitHub
repositories are scanned, and a CI job can submit a Terraform plan
([`docs/iac-plan.md`](iac-plan.md)). Terraform and manifests are judged by the live posture checks,
with the same check IDs as the deployed resource ([ADR 102](adr/102-iac-posture-reuses-the-registry.md)):

- **Terraform evaluation:** variable defaults, `terraform.tfvars` and `*.auto.tfvars`, inputs
  passed to modules in the same repository, locals and pure built-in functions (including
  `jsonencode`). `for` expressions, values from resources and data sources, and modules from a
  registry or git are unknown.
- **Translated types:** AWS security groups and their rule
  resources, instances, launch templates, load balancers and listeners, EKS, Lambda, EBS, S3 and
  its split resources, RDS instances and clusters, ElastiCache, OpenSearch, KMS, CloudTrail,
  Secrets Manager, SQS, ECR, IAM policies and role trust; GCP storage buckets, firewalls, Cloud
  SQL, GKE and Compute instances; Azure storage accounts, NSGs and rules, Key Vault, SQL server,
  AKS, web and function apps, container registries and managed disks; GCP also KMS keys and
  BigQuery datasets.
- **Kubernetes:** pod templates of Deployments, StatefulSets, DaemonSets, Jobs, CronJobs and Pods,
  and Roles, ClusterRoles and their bindings, through the collector's own mappings.
- **Dockerfiles:** root user, `ADD` from a URL, unpinned base image, a download piped to a shell,
  disabled TLS verification, credentials in `ENV`/`ARG`, and well-known credential formats.
- A check that needs a value known only after apply, or a runtime fact, is counted unknown, never
  clean (`iac_checks_unknown` on the repository).
- Findings resolve when a complete scan of their source (Terraform, manifests or Dockerfiles) in
  the repository no longer raises them. A truncated tree, a file over a cap, an unreadable or
  unparsable file, a Helm template or Kustomize directory, or an evaluation that ran out of its
  per-scan budget keeps that source's findings open; a check that went unknown keeps its finding
  open too.
- Finding detail links a live finding and the IaC finding of the same check through Terraform
  state ownership (`code_links`).
- An IaC finding never fails a compliance control or framework requirement, and never brings a
  cloud into scope: it sits on the repository, and the code may be a sample, a fork or a module
  that was never applied. Compliance lists it apart as `declared_checks` ("declared in code; no
  live evidence"). On a connected cloud the live check decides the state; on a cloud with no
  connector or inventory the control stays out of scope.

Declared infrastructure (k8s manifests, Terraform state, CI-workflow role federation, role ARNs
and service-account emails written in repo files) is also joined to the live graph by
deterministic keys. Terraform state resources inside a remote module are tied to the deploying repo at
medium confidence, with the module source and ref on the edge.
For Terraform security groups and EC2 instances, state and HCL can propagate a unique declaring `.tf`
path to fix-location evidence. Incomplete or ambiguous reads do not establish a path; module
addresses and source can still give an agent a starting point.

## Data-sensitivity tagging

Storage assets are tagged with a likely data class using a
name/tag heuristic. Content is not scanned.

## Reasoning and governance

In **Settings → Knowledge & Skills**, Estate Context shows connector environment declarations, finding ownership, Kubernetes coverage and declared claims, with unread or truncated sources marked. Finding Detail's **Action Plan** brings together fix location and guidance. **Continue with my agent** copies a prompt, while **Teach Vulngraph** lets an admin supply missing context inline, including a one-click environment preset. **Inbox** (`/decisions`) opens on the risk-ranked Approval Queue, describes the consequence of a decision in one line and surfaces knowledge proposals. Human-confirmed environment claims carry a custom `{label, tier}`; an `unobserved` check is a declaration, not independently confirmed evidence ([Notes](notes.md)).

For source and IaC remediation, your coding agent follows `plan_code_fix`, opens a PR with its own access under the plan's review gate, and links it with `link_pull_request`. A later cloud sync can establish whether the live finding resolved. Vulngraph does not write to the repository. The eight-action cloud executor is optional, opt-in emergency containment with human approval; cloud-write controls are hidden when a plan cannot run on a read-only connector.

The optional AI Chat panel offers Normal, Wide and Expanded widths and a drag handle. Tool calls stream `tool_start` and `tool_done` events, shown in a collapsible “Checked N sources” trail. Chat can read `get_review_queue`, `get_finding_belief`, `list_notes`, `search_knowledge` and `list_drift_events`. It can draft **Suppress Finding**, **Accept Risk Verdict** or **Compliance Exception** cards; a signed-in admin must confirm the action. Markdown supports tables, blockquotes and copyable code blocks; chat also has bottom-pin scrolling, Retry and a thread context chip. `⌘K` opens the command palette with Ask Vulngraph AI and built-in Cypher queries; `j`/`k`, Enter and Esc navigate Findings and Assets lists. Graph Explorer has multi-word keyword search for its built-in query library, and sidebar routes preload on hover or focus.

For higher-scoring findings, the respond worker asks an LLM
(any supported provider: the Anthropic API or an OpenAI-compatible server, hosted or local; see
[`docs/llm-providers.md`](llm-providers.md))
for an action plan, with the graph context attached. Every state-changing plan waits for a
person; only read-only `observe` plans need no approval. Confidence comes only from people:
their denials (from a signed-in session or an email link; an API key cannot record a verdict)
and the results of fixes a person approved that then ran. It sets how urgently a proposal is
raised, not whether a person is asked. The safe-to-fix band grades a change, so an `observe`
decision is labelled **Read-only** instead, on the verdict queue, the Inbox, the proposed
fix and the finding panel. The LLM output is advisory: a proposed plan or severity verdict is a
suggestion for a person to judge. An approval webhook receiver you wire up to act on
approvals is outside the executor's checks
([Approval webhook](security-hardening.md#approval-webhook)).

The quality of the LLM's decisions is not measured in CI. CI unit-tests prompt building and
response parsing against a fake model, which catches structural breakage, not bad judgement.
Two small hand-written golden sets make real LLM calls and run only when someone starts them:
locally (`go test -tags=eval ./internal/reason/`) or through the manual
`.github/workflows/eval.yaml` workflow. Nothing runs them on a prompt or model change. The
respond set (10 cases) checks one thing per case: whether the reasoner picks a read-only
`observe` plan or proposes an action. Every case must pass. It does not grade the rationale or
which action class is proposed. The adjudicator set (8 cases) checks only whether a
high/critical verdict holds or is demoted, and passes at 7 of 8. Each case is sampled once, so a
green run is one draw from a non-deterministic model, not a pass rate. No results are published
for any model.

The Drift page groups a window's changes by kind, asset type, provider, account, region and a name
mask: only generated characters are masked (digit and hex runs become `#`), so names that differ in letters,
such as `prod` and `stress` or one tenant and another, never share a row, and churn reads as one row with its count, open findings and
worst risk. Every count is the server's exact count over the window, read kind by kind (up to 20,000 changes
of a kind; more says the counts are lower bounds), so first sightings never push out a new exposure. The
estate overview counts the same window. Hide rules (`/api/drift/mutes`, admin only, or `mute_drift` over MCP)
hide matching changes from that page and `summarize_drift` only: they never suppress a finding or change a
score, every rule expires, a rule without a kind never hides a new exposure, and the page counts what they
hide.

The Drift page's own events need no LLM. A new asset is called created or launched only when its
collected creation time (`created_at`, `pod_created_at`) lies within a day before it was first seen;
otherwise it reads "first seen", which may be a new resource or one newly readable to the connector
(a region, account or IAM read for the first time). Most AWS and GCP types record no creation time.

**Drift analysis** is an LLM reading of each connector's new inventory changes (the `drift_analysis`
purpose). It is off by default (`DRIFT_ANALYSIS_ENABLED`), advisory, and never starts a scan: it writes a
summary, an exposure judgement and a recommended, not needed or unknown scan call, shown on the Drift page
and over MCP. Evidence is checked against the assets in the prompt, and a "not needed" is only kept when every input was known and the batch was not truncated.
A failure or an exhausted budget gives unknown, never "no scan needed". It has no scan-start tool or executable profile suggestion. Its quality is checked only by a six-case opt-in drift set.

## Detections, alerting, MCP

Scheduled Cypher detections, outbound Slack and webhook alerts,
and a JSON-RPC 2.0 MCP endpoint (`POST /api/mcp`) with scoped `gph_` keys, so any MCP client
can query the graph. Sign-ins (and refused ones), sign-outs, live cloud reads (over MCP and in
chat), executions, suppressions, manual finding resolves, and changes to connectors, users, API
keys, alert channels, the approval policy, saved queries are written to
`audit_events` ([list](security-hardening.md#what-is-recorded)); other reads are not audited
per call, and an API key records only `last_used_at` (and an `auth.api_key_refused` row when a
session-only route turns it away).

The investigation chat and MCP clients read the same evidence. Each chat turn starts with a
small estate overview (open findings, graph readiness, connectors, the last day's inventory
changes, suppressions), normally under a minute old and up to five minutes old when a refresh is failing or slow; a section that could not be read is shown as not
measured, never as zero, and MCP serves it as `get_estate_overview`. The chat can
`investigate_resource` (one asset, IP, instance ID, ARN or hostname, with the asset, its
highest-scoring findings as compact rows and the blast radius: the assets it can reach),
`search_assets` and `get_finding_context`, and `list_findings` can be narrowed to one
`resource_id`. Every finding that `list_findings` and `investigate_resource` return says whether
it is suppressed, whether its exception expired, or that its suppression status could not be
read, and `get_finding_context` carries the finding's own suppression, so a silenced finding is
not described as an open problem. On the Anthropic provider the
conversation so far is cached between the steps of a tool loop. MCP `add_note` and the
[notes](notes.md) on an asset or finding give assistants the context people recorded, and
`investigate_resource` carries the [runtime events](runtime-events.md) your runtime sensor
reported for the asset (samples, context only, never used for scoring).

MCP clients connect with OAuth when `MCP_OAUTH_ISSUER` is set: a client needs only the endpoint URL,
and a person approves it on a consent page, choosing its role and limits
([connect a client with OAuth](agent-access.md#connect-a-client-with-oauth)). API keys and workload
identity tokens work too.

MCP clients can request `?profile=developer` (up to 11 tools), `?profile=context`, `?profile=triage` or `?profile=full` (default); a profile narrows tools, never expands credential permissions. The `fix-finding` and `review-this-repo` prompts guide a code fix or repo review; `list_findings(repo=...)` returns repo-linked findings with completeness flags. `propose_knowledge` records a lead for human confirmation. The five [security context primitives](context-primitives-spec.md) are `get_context_bundle`, `trace_paths`, `check_assertions`, `diff_scope` and `get_context_coverage`. Assertions can target an account directly; compact coverage output reports source gaps and limits. MCP lookup identifiers and check IDs round-trip escaped untrusted markers.

Agents can also propose a fix instead of running it: a person approves, denies or asks for changes,
other agents can give second opinions, and the proposing agent carries out an approved fix once
through the executor, on AWS in a session limited to that one action and resource. People hand
investigations to agents through the same queue
([proposals and the agent queue](agent-access.md#proposals-and-the-agent-queue)).

A key or an agent identity can be limited to some MCP tools and some cloud accounts. With an
account limit, Cypher runs over the accounts' part of the graph only (other accounts' nodes are
hidden from scans, lookups and edges, so counts and paths leave them out), asset and finding reads
are filtered, and tools that cannot honour the limit refuse the credential
([limit an agent](agent-access.md#limit-an-agent-to-some-tools-or-accounts)).

## Runtime

Vulngraph runs no sensor of its own. It takes what the sensors and cloud detectors you already run
report, attaches it to the asset it is about, and shows it beside that asset's exposure and
findings.

- **Cloud threat detections become findings.** GuardDuty findings (AWS), Security Command Center
  threats (GCP) and Microsoft Defender for Cloud alerts (Azure, with the existing `Reader` role) are
  imported as `threat` findings on the resource they name. A Defender alert dismissed or resolved
  in Azure closes its finding, and so does one a complete listing no longer returns; a failed read
  closes nothing and opens an `azure-defender-alerts-unread` coverage finding on the subscription
  until a read succeeds. A GuardDuty EKS runtime finding moves onto the Kubernetes connector's pod when
  exactly one collected cluster states the EKS cluster's OIDC issuer and the pod is live, and stays
  on that pod after the pod is deleted, for as long as the pod's row is kept. A threat these
  providers still list stays open after its resource is deleted; it closes when the provider stops
  listing it. A listing that fails or is capped closes nothing, and says so: GuardDuty opens an
  `aws-guardduty-listing-unread` coverage finding on the account (naming each region and its AWS
  error code, a region denied to the connector included) and SCC a `gcp-scc-listing-unread` one,
  each closed by the next complete read. They are not debounced: one failed sweep opens one. An ECS container finding stays keyed by its task container, which no collected asset
  matches.
- **Sensor events arrive over one endpoint.** Falco (through Falcosidekick), Tetragon (through a log
  shipper), Sysdig Secure (Event Forwarder) and GuardDuty Runtime Monitoring (EventBridge) post their
  own JSON to `POST /api/runtime-events/{cluster}` with a `runtime_events` key. Each event attaches by
  exact id to the pod's workload, the pod or the cluster, or is kept as unmatched
  ([runtime events](runtime-events.md)).
- **Container drift.** The image scan records every executable path in each image. An exec a sensor
  reports in a container whose image does not hold that path, or an exec from memory, is stored as
  a "Container drift" sample on the workload. An image that was not scanned, was walked only in part
  or holds more than 65,536 executables is unknown, never clean.
- **What an event hit.** The runtime events section, the investigation and the chat show the images
  the sampled containers run, their open, critical, high and known-exploited findings, and the
  asset's internet exposure.
- **Alerts, if you opt in.** With `RUNTIME_EVENT_FINDINGS=critical`, a critical event from an
  authenticated key raises an alert-only finding and a `runtime_alert` notification, at most one
  per asset, sensor, rule and hour. It is never scored, prioritised, adjudicated, suppressed or
  remediated ([ADR 103](adr/103-runtime-events-as-alerts.md)).
- **Secrets and malware in images, if you opt in.** With `IMAGE_CONTENT_SCAN=on`, the image scan
  searches each file of every layer for provider credentials and, with `IMAGE_MALWARE_SHA256_FILE`,
  matches file hashes against your offline list and, with `MALWARE_RULES_FILE`, against rules in a
  documented subset of YARA (you supply the rules; none ship). A file a later layer deletes is still searched,
  because the earlier layer still holds it. A finding names the file, line and a fingerprint, never the
  value; a scan that reached a cap says so ([configuration](configuration.md)).
- **Secrets and malware on VM disks, if you opt in.** With `DISK_SCAN_ENABLED` and
  `DISK_SCAN_CONTENTS=on`, the agentless disk scan also walks each VM's files with the same rules, lists the npm, PyPI, RubyGems and Go packages it finds, and applies `MALWARE_RULES_FILE` (a YARA subset) when set.
  A credential becomes a node the VM holds, so it raises the VM's score; a walk that reached a bound
  says so, and a disk not walked reads as unknown ([ADR 096](adr/096-opt-in-vm-disk-scanning.md)).

## Observability

Native ClickHouse connections use LZ4 compression by default. A bounded, account-scope-isolated singleflight TTL read cache serves `GET /api/compliance`, `GET /api/compliance/frameworks`, `GET /api/findings/clusters` and `GET /api/cost/opportunities`; errors are not cached and relevant writes invalidate entries. `/api/queue` and `/api/queue/summary` do not use this TTL cache. Requests with `Cache-Control: no-cache` or `no-store` bypass it.

Off by default: Prometheus `/metrics` (`METRICS_PORT`) and OpenTelemetry
tracing (`OTEL_EXPORTER_OTLP_ENDPOINT`).

## Process modes and sign-in

The binary has three long-running modes: `serve` (HTTP API + UI), `worker` (sync, correlate, enrich,
respond and inventory jobs) and `scanner` (runs opt-in disk-volume reads in isolation; in the
Helm chart it gets neither `GRAPH_SECRET_KEY`, the LLM key nor a cloud identity, see
[`security-hardening.md`](security-hardening.md#credential-isolation)). Its
datastore users are its own (`graph_scanner`): River's job tables and the disk-scan tables on
Postgres, and the schema readiness ledger on ClickHouse, and nothing on
users, API keys or connectors, so code running in the scanner cannot make itself a Vulngraph
admin through the database. It can still enqueue or delete River jobs and write disk-scan results. Docker Compose has no scanner pod; there scans run inside the worker, which holds
everything, so treat the Compose stack as an evaluation setup. Sign-in is local
email/password accounts (`graph user create`; turned off behind IAP or oauth2-proxy unless
`PASSWORD_LOGIN_BREAK_GLASS=true`), Google OAuth, Okta OIDC, GCP IAP, or a cluster
oauth2-proxy. `BYPASS_AUTH` turns authentication off; see
[`docs/security-hardening.md`](security-hardening.md) before using it. Some layering
rules are lint-enforced (storage imports in domain, handler and service files;
the LLM SDK quarantine) and the rest are checked in review; see
[`CONTRIBUTING.md`](../CONTRIBUTING.md).

## Post-quantum TLS inventory

Vulngraph can inventory TLS configuration where the provider exposes it. For example, a GCP target proxy with `post_quantum_key_exchange_policy=ENABLED` records a policy that permits hybrid key exchange with a compatible client. An individual connection can still negotiate a classical group. A TLS 1.3 cipher suite such as `TLS_AES_128_GCM_SHA256` does not identify that group.

| Surface | Evidence and scope |
|---|---|
| AWS | For ALB and NLB listeners, a finding identifies a policy known to use only classical key exchange. An unrecognized or unread listener policy leaves an existing finding open until Vulngraph obtains conclusive evidence. CloudFront reports viewer policies permitting pre-TLS-1.3 connections. ACM reports issued certificates with classical public keys as migration inventory. These describe three separate properties. |
| GCP | HTTPS and SSL target proxies carry the attached policy's `postQuantumKeyExchange` mode as asset metadata. Google applies its rollout default to supported load-balancer frontends when no explicit mode is set. An unread referenced policy or an ambiguous frontend leaves the mode unknown. Provider defaults can change over time. [Compute SSL policies](https://docs.cloud.google.com/compute/docs/reference/rest/v1/sslPolicies) |
| Kubernetes | An observable kube-apiserver mirror pod can expose the configured TLS group IDs in `apiserver_tls_curve_preferences`. Missing settings on a replica leave the field unknown. This evidence applies to the API server. Ingress, service meshes and application TLS each have their own termination point. [kube-apiserver flags](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/) |
| Azure | Application Gateway, Web Apps and Storage provide minimum-TLS posture. Azure Front Door exposes a separate domain key-exchange policy for the client-to-edge hop; Vulngraph does not currently collect it. [Front Door key exchange](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy) |
| OCI | The OCI connector inventories buckets, Compute instances, OKE clusters, volumes, file systems, networking, Vault keys, IAM users and policies, and tenancy settings, but not load balancers. Oracle documents `sslCipher` and `sslProtocol` in load-balancer access logs; those fields alone cannot establish hybrid TLS 1.3 key exchange. [OCI load-balancer log fields](https://docs.oracle.com/en-us/iaas/Content/Logging/Reference/details_for_load_balancer_logs.htm) |

AWS listener findings evaluate FIPS and post-quantum capability independently. For example, a known ML-KEM policy can still produce a FIPS finding if AWS designates it as non-FIPS. A missing policy name leaves both checks inconclusive for that listener.

GCP global HTTPS and SSL target proxies currently share an inventory ID format. If the two lists contain the same name, the collector reports a partial sync and withholds that ID. A failed list can also leave the other kind's global IDs ambiguous. Regional HTTPS proxies use region-scoped IDs.

Passive observations require a source that records the selected group. AWS documents `tls_keyexchange` in ALB connection logs, and compatible NGINX TLS terminators can log `$ssl_curve`. Vulngraph does not ingest these handshake records today. [ALB connection log fields](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-connection-logs.html) · [NGINX SSL variables](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_curve)

## Vulnerable-cloud scenario coverage

The CNAPPgoat, CloudGoat and Stratus matrices grade what each scenario plants or does. An upstream inventory pins the scenario names and commit. Run `go test ./internal/checks -run '^TestGoatCoverage' -count=1` to check every mapping offline. The weekly benchmark workflow compares the pins with the upstream directory trees. A wildcard grading a new scenario still requires review.

A grade of `covered` identifies a check or engine expected to detect the condition. To report a **verified detection**, record the exact input or upstream revision, required permissions and switches, the planted condition, its fixed twin, the expected finding and resource IDs, and the command or run that observed them. Record the evidence source, such as a fixture, an emulated API, or a live deployment. A posture finding for permissions that make an attack possible is different from observing that attack execute.

For a **verified agent answer**, exercise the production tool with those observations. Assert the resource IDs, relationship and evidence behind the answer, what it returns when visibility is missing, and how the answer changes after remediation. Where the graph adds context, include two resources with the same scanner finding and different operator answers. Preserve structured results so CI can check them independently of model wording.

Report performance separately. A reproducible scan comparison pins the artifact digests, scanner and advisory versions, resource limits, enabled collectors, and workload. Measure cold and repeat scan time, bytes read or pulled, peak memory, and observation-to-answer latency. Compare competing products only on the same fixtures, with equivalent access and disclosed differences in configuration.

[Scenario matrices](https://github.com/vulngraph/vulngraph/tree/main/internal/checks/goatcoverage) · [MITRE ATT&CK mappings](attack-coverage.md)
