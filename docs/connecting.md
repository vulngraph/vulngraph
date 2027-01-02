# Connecting your accounts

One page per provider, from "I have nothing set up" to a synced connector. Every collector is read-only. The
exact grants, call by call, are in the permission references this page links to.

You create connectors under **Settings → Connectors → Add connector**, then press **Test** (where offered) and
**Sync now**. A permission error on the connector names the grant it is missing.

## Choose how Vulngraph authenticates

| Provider | Preferred | Stored credential (fallback) |
|---|---|---|
| AWS | The identity Vulngraph runs as (EKS Pod Identity, IRSA or an instance role) assumes a read-only role in each account | Static access keys on the connector |
| AWS Organization | One StackSet puts a read-only role in every account ([guide](onboarding-aws-org.md)) | Access key for the hub, stored once |
| GCP (`gcp`) | `ambient`, `workload_identity_aws`, or `workload_identity_oidc` | `service_account_json` |
| GCP organization (`gcp_org`) | The same GCP auth modes, applied to discovered projects ([guide](onboarding-gcp-org.md)) | `service_account_json` stored on the parent |
| Azure (`azure`) | `ambient` or `workload_identity_oidc` | `client_secret` or `client_certificate` |
| Azure tenant (`azure_tenant`) | The same Azure auth modes, applied to discovered subscriptions ([guide](onboarding-azure-tenant.md)) | `client_secret` or `client_certificate` stored on the parent |
| GitHub | A GitHub App (always a stored private key) | |
| Okta | A read-only API token (always stored) | |
| Google Workspace | A service-account key with domain-wide delegation (always stored) | |
| Kubernetes | The in-cluster service account | |

Stored credentials are encrypted at rest under `GRAPH_SECRET_KEY`
([details](../deploy/README.md#connector-credential-encryption)). A stored credential is only as narrow as what
you grant it, so create a dedicated identity for Vulngraph and give it the minimum.

## Give Vulngraph a cloud identity (once)

Skip this when you run the local Compose stack with stored credentials. For Kubernetes and the Helm chart, the
worker and serve pods federate their service account, so no cloud secret is stored. The commands are in
[Cloud auth: OIDC](../deploy/README.md#cloud-auth-oidc):

- **AWS, OIDC web identity:** register the cluster's OIDC issuer as an IAM OIDC provider with audience
  `sts.amazonaws.com`, create a base role that trusts the `graph` service account, then set `aws.enabled` and
  `aws.roleArn` in the chart. On EKS you can annotate the service account for IRSA instead.
- **GCP, Workload Identity:** create a collector service account, grant it `roles/viewer` and
  `roles/iam.securityReviewer`, bind the `graph` Kubernetes service account to it, then set
  `serviceAccount.gcpServiceAccount`.
- **Azure, Workload Identity:** annotate the service account with `azure.workload.identity/client-id` and set
  `serviceAccount.azureWorkloadIdentity: true`.

## AWS, one account

To discover Kubernetes connectors for EKS clusters, see [Automatic EKS discovery](#automatic-eks-discovery)
and its discovery and endpoint options.

1. **Deploy the read-only role in the account you want to scan.** Use
   [`deploy/aws/graph-readonly-role.yaml`](../deploy/aws/graph-readonly-role.yaml). It grants `SecurityAudit`
   and `ViewOnlyAccess` plus the few reads those policies miss, and nothing that writes. Set `HubRoleArn` to
   the role Vulngraph runs as (the base role above) and `ExternalId` to a random string you keep.
2. **Create the connector.** Provider **aws**, then:

   | Field | Value |
   |---|---|
   | `role_arn` | the `GraphReadOnly` role you just created |
   | `external_id` | the same ExternalId |
   | `region` | the home region to sweep from |

   No role yet, only an existing user? `aws_access_key_id` and `aws_secret_access_key` work in place of
   `role_arn`, as a migration path.
3. **Sync now.** Optional extras: [VM software inventory](iam/vm-software-inventory.md), [VM disk
   scanning](iam/disk-scan-aws.md) (off by default), [bring your own agent](iam/byoa-inventory.md), [ECR image
   scanning](iam/ecr-registry-scanning-permission.md), [Terraform ownership](iam/README.md) (read its warning
   first, state files can hold secrets) and the other [permission references](iam/README.md).

Many accounts? Use [AWS Organization onboarding](onboarding-aws-org.md) instead: one StackSet, no key copied
into any account, new accounts picked up automatically.

**A large account.** A sync splits the account into one job per scope (each region, plus the global
services such as IAM), at most six running at once, spread over every sync worker
([ADR 117](adr/117-per-scope-sync.md)). The scopes are read least recently read first, and the order is
remembered across restarts; the run has 45 minutes, and a scope it did not reach in that time leads the
next one. A scope whose job fails is unread, so nothing in it is retired, and the sync is `partial`. The
jobs of one account share one IAM rate budget, kept in Postgres, so the region jobs' IAM reads do not
throttle each other, and an IAM throttle one of them meets holds the others back too. An account whose regions cannot be
listed is synced in one job, which has 20 minutes to collect; there, global services hold at most half of
the 20 minutes (all but a fifth when they lead), so the regions always advance. IAM roles are read from the
`iam:GetAccountAuthorizationDetails` listing the read-only role already allows. A region the collector's
network cannot reach (an egress firewall, a proxy, no route, DNS) is skipped after a probe of about 25 seconds
and reported unread with the cause; the note then says to check the collector's egress, not the role. A
sync left partial only by its time budget or an unreachable region is `in_progress` (amber); any other
cause makes it `partial` (red). Either way its note names what was not read, where and why, for example
`security group not fully read (eu-west-1): access denied (UnauthorizedOperation): the connector's role lacks the permission`.
When AWS names the denied action, the note names it too, for example `AWS denied
bedrock-agentcore:ListAgentRuntimes to the connector's role`. The cause can be a grant the role lacks, a
permissions boundary, a resource or VPC endpoint policy, or an explicit deny, a service control policy's
among them (a denial whose message names a service control policy gets its own note). An action `GraphReadOnly`'s managed policies already grant that is denied in one
region only points at one of the others, not at a missing grant. Nothing it did not read is retired or
closed.

**What an AWS sync retires.** A resource is retired, with its open findings resolved as
`resource_gone`, when a listing that region read in full no longer returns it, even on a sync that
another region or service left partial. This covers EC2 instances, security groups, VPCs, subnets,
Elastic IPs, EBS volumes and snapshots, Lambda functions, EKS clusters, ACM certificates, Secrets
Manager secrets (one scheduled for deletion counts as gone), SSM SecureString parameters, ECR
repositories, SNS topics, RDS, Redshift, OpenSearch, DMS, ElastiCache, MSK, EFS, FSx, Backup vaults,
DynamoDB, DAX, Kinesis, Firehose, Glue, Athena, S3 directory buckets, network ACLs, transit gateways,
VPN and Client VPN endpoints, launch templates, spot fleets, Auto Scaling, target groups, API Gateway
stages and domains, Network Firewall, and the SageMaker, Bedrock AgentCore, WorkSpaces, Transfer,
CloudFormation, Step Functions, MQ, SES, Service Catalog, Connect, DataSync, Private CA,
CodeBuild, Cognito, EMR, AppSync and Elastic Beanstalk listings. Two global listings retire too: IAM
roles, when the account's role listing read every page, and S3 buckets, when every listed bucket was
read. A role or bucket retires only once two such listings at least two hours apart both miss it. A
listing that failed or was cut short
retires nothing in that region, and a listing retires only rows of the account it read, so a connector
repointed at another account never retires the old account's inventory. An ECS service's `runs_image` edges are its running images only: when
its running tasks were all read, edges to images of earlier deployments are removed.

**A region that can never be read.** A region that has been unreachable on every sync for more than 24
hours, and that nothing was collected from, is excluded as unreachable, whether or not it was read in full
before (an opt-in region an egress rule blocks, or one a network change cut off). One
failed connection starts that clock but excludes nothing; a sync that reaches the region resets it. It is a
known coverage gap, not a partial sync: fix the collector's egress, or add the region to `excluded_regions`
to leave it out for good. Inventory read there before stays as last known and is not retired. The connector lists it under **Coverage gap**,
Posture's **What is assessed** names it, and the auditor export adds it in an `excluded_regions` column. The
cloud's controls are then evaluated over the regions that were read, and the sync reconciles deletions and
resolved findings in those regions as for a complete sync. Once the region can be reached and is read, the
gap closes. To drop a region on purpose, set the optional `excluded_regions` field to a
comma-separated list of region names, for example `me-south-1,ap-east-1` (on an `aws_org` connector it
applies to every account). Those regions are not collected, and Posture names them the same way. Inventory
read there before you excluded the region stays as last known: it is not retired, the Assets page marks it
as in an excluded region, and its findings do not fail a control. Its resources do not count as evidence
that a check passes either, and that includes S3 buckets, which are listed globally and stay fresh. A
control can still pass on the regions that were read, and Posture names the excluded regions beside it.
Only a check whose every resource sits in an excluded or unread region reads not assessed, with the reason
`unread_regions` naming those regions and resources.

**A service a region does not run.** Not every AWS service, or every listing of one, exists in every region:
CodeBuild, Service Catalog and SageMaker skip some regions, one SageMaker listing can be missing from a
region that runs the rest of SageMaker, and RDS Proxy is not in every RDS region. Such a read is not
applicable: the connector lists it under **N/A, not offered in the region**, and it neither makes the sync
partial nor counts as read. Only AWS's own answer marks a read N/A: the service's standard endpoint does not
resolve while the region's EC2 read works, or the service answers `UnknownOperationException` or
`InvalidAction`. A custom endpoint, a DNS failure for a service AWS runs everywhere, and any denied read
(`AccessDenied`) stay named gaps in the sync note.

### AWS changes from CloudTrail

Nothing to set up. Every 5 minutes the worker reads each AWS account's CloudTrail event history
(`cloudtrail:LookupEvents`, which `SecurityAudit` grants) for write calls since each scope (a region, or the
global services) was last read in full, going back at most an hour. A write there schedules a full sync of
the account that reads the written scopes first, no sooner than 15 minutes after its last sync and never
later than its periodic sync. An account gets at most two such syncs an hour; past that its writes wait for
its periodic sync, and `graph_change_sync_budget_exhausted_total` counts it. A connector whose last sync
failed is not probed: it keeps its normal retry and backoff. A change typically reaches its findings in 15 to
30 minutes: CloudTrail's own delivery (about 5 minutes, up to 15), the next check, the sync, partial
correlation and scoring.

These writes do not count:

- failed calls;
- calls made by Vulngraph itself (the connector's role or access key), and the IAM report jobs every sync
  starts (`GenerateCredentialReport`, `GenerateServiceLastAccessedDetails`);
- calls AWS makes on its own: a `userIdentity` of type `AWSService`, a service-linked role
  (`role/aws-service-role/...`), or a call another AWS service made for the caller (`invokedBy` an AWS
  service or `AWS Internal`). A CloudFormation deploy (`invokedBy` `cloudformation.amazonaws.com`) does count,
  and so does Identity Center provisioning a permission set's IAM role in a member account (an IAM write
  invoked by `sso.amazonaws.com` or made by `AWSServiceRoleForSSO`);
- sign-in, session and console-shell calls (`sts`, `signin`, `sso-oauth`, the Identity Center portal's
  `Authenticate`, `Federate`, `Logout` and `GetRoleCredentials`). Identity Center administration, such as
  account assignments and permission-set changes, does count;
- continuous churn: log streams, SSM heartbeats, inventory and sessions, ECS state reports, Security Hub
  finding imports and updates, Config evaluations, Auto Scaling lifecycle heartbeats, KMS grants and Athena
  queries. Network interfaces Lambda or ECS manage are already left out as AWS's own calls; one a person
  creates or changes counts.

Anything filtered out is still read by the periodic sync. The history only brings a sync forward. A quiet
history, or one the worker could not read in full (a denied or throttled call, more than 1,000 write events
in a region, a scope last read before the one-hour lookback, an account the 5-minute check ran out of time
for), never postpones a sync: the account keeps its periodic schedule, and those scopes are logged and
counted as `unread` in `graph_change_probe_scopes_total`. `graph_change_latency_seconds` measures every
sync run from its origin to four stages: its findings recorded (`findings_recorded`), the first partial
correlate over the assets it changed (`partial_correlated`), the first graph rebuild that read the load-set marker
after its writes landed (`graph_visible`, both times read on the Postgres clock), and its findings scored (`finding_scored`). The `origin` label says where the
clock starts: `cloudtrail` is the probed CloudTrail event time, only for a sync that read every changed scope
in full; `webhook` is the webhook's arrival; `sync` is the sync's own start, for a periodic or manual sync,
which measures the pipeline but not the time since the change. Filter on `origin` in a dashboard or alert: `origin="cloudtrail"` is what the metric measured before. Each run is named in the logs by
`sync_run_id` (its River job id), from `connector sync started` to the scored findings' `change latency`
lines. A run's `finding_scored` line folds its pages into at most one line per 30 seconds; the last
pages are logged within a minute even when nothing else is scored, and at the latest when the worker stops.

### Refresh an EC2 security group after a rule change

Run one full sync first. Set `event_queue_name` on the AWS connector and
`AWS_RULE_EVENT_CONNECTOR_ID` on the worker to that connector's UUID.
Use a dedicated standard SQS queue in the connector's home region. Grant the
connector role `sqs:GetQueueUrl`, `sqs:ReceiveMessage` and `sqs:DeleteMessage`
on that queue. Limit the queue's send policy to the EventBridge rule ARN and
configure a dead-letter queue for deliveries that repeatedly fail.

Enable CloudTrail management write events and target the queue from an
EventBridge rule in the same account and region using this pattern:

```json
{
  "source": ["aws.ec2"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventSource": ["ec2.amazonaws.com"],
    "eventName": ["AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress",
                  "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupEgress",
                  "ModifySecurityGroupRules"]
  }
}
```

The worker reads the current rules for the named group, checks ownership,
updates its CSPM findings and requests partial correlation. A targeted read
does not advance the full inventory timestamp or prove any other asset was
deleted. Keep periodic inventory enabled for missed notifications, groups
without a baseline and graph reconciliation. This intake supports one
configured connector per worker process. See the [EC2 event reference](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-ec2.html).

### Reconcile a discrepancy reported by an agent

An admin MCP client can request a reread of one inventoried EC2 security group
in its AWS account connector's home region. Run a full inventory first. Use
matching server and worker versions, and keep periodic sync enabled. AWS
workers need at least two Postgres pool connections (default 30).
The request works independently of the SQS event configuration.

For example, after a live describe shows a change to SSH ingress:

1. Call `request_security_group_refresh` with
   `{"connector_id":"<account connector UUID>","resource_id":"sg-0123456789abcdef0"}`.
   Use the returned `refresh_id` string. The worker obtains the account and
   region from inventory, checks the AWS identity and fetches the rules itself.
2. Call `get_resource_refresh_status` with `{"refresh_id":"<returned ID>"}`.
   The stages in order are `provider_read_and_findings`, `partial_correlation`
   and `worker_graph`. Each stage reports its queue state while outstanding.
   A retryable job still has work to do. A discarded or cancelled stage needs
   investigation. Status is available while River retains the job records.
3. At `worker_graph_ready`, query the findings and relevant relationships
   again. This confirms the live graph engine replicas synchronized after the partial
   correlation; derived edges retain their normal freshness and retirement rules.
   `graph_disabled` means the deployment has no worker graph. `unconfirmed` means a completed job lacked
   the evidence needed to confirm its successor or publication. `unavailable` means
   the corresponding job record could not be found.

Requests are audited and limited per admin to one per minute with a burst of
two. Overlapping requests can share a queued provider read. If the request returns `busy` because that read is
already running, retry the request for a newer discrepancy. A targeted read
leaves full inventory success and deletion evidence untouched. A live describe
on its own continues to be read-only.

### Refresh one cloud connector and follow it to the worker graph

When a live check disagrees with inventory, an admin can call
`request_connector_refresh` with `{"connector_id":"<connector UUID>"}`.
The worker rereads the configured scope using the connector's credentials.
The request does not accept replacement resource data. Choose the connector
that owns the observation:

| Connector | Example discrepancy to investigate |
| --- | --- |
| AWS account | A changed security group affects several attached resources. For a single home-region group, the targeted tool above costs less. |
| GCP project | A higher-priority VPC firewall deny overrides an SSH allow on one network. Recheck both the finding on the firewall and the VM's exposure edge. |
| Azure subscription | An NSG rule or its NIC/subnet attachment changed. Inspect the affected VM and both attachment levels. |
| OCI | A bucket's public access changed in a configured compartment and region. |
| Kubernetes | A workload's pod security settings changed in the configured cluster. |
| Cloudflare | A DNS record's target or proxy flag changed in the configured zone. |

Poll `get_resource_refresh_status` with the returned `refresh_id`. The stages
are `connector_inventory`, `full_correlation`, then `worker_graph`. A full
correlation reads across the estate, so use this path for investigated
discrepancies. A `busy` response means retry later for a tracked observation.
If the collector reports incomplete inventory, the receipt ends at
`partial_inventory`. Check connector health and permissions before retrying.
A graph-disabled deployment ends at `graph_disabled`. At `worker_graph_ready`,
query the finding and relationship again. A graph rebuild that rejects an unexpected drop in inventory retains the previous
graph and the receipt stays at the graph stage for retry or investigation.

For Azure, a complete NIC and subnet NSG observation can retract a VM's
previous exposure after either layer closes the last open path. Check for
other public interfaces before expecting the edge to disappear.

For GCP public NICs the worker reads effective firewall rules for the owning
VPC and region, including Shared VPC. It evaluates supported CIDR and
protocol/port rules in hierarchy, network-policy and classic enforcement
order. Secure tags, advanced matchers, ambiguous same-layer ordering, unsupported
actions, and oversized rule sets leave the endpoint at possible exposure.
A failed host-project read also marks the inventory partial. The GCP firewall
finding still describes the classic rule's configuration; the VM relationship
describes the effective network evidence.

For OCI Compute, inspect `oci_public_ipv4_paths` for the primary public IPv4
on each attached VNIC, subnet, selected route table, enabled internet gateway
and security list or NSG admitting world ingress. This produces a **possible**
edge. It does not measure guest firewalls, ZPR, secondary addresses, IPv6,
per-private-IP routing or a working return path. More-specific routes can also
alter reachability. Cloudflare DNS describes DNS configuration.

## Cloudflare DNS

Create a custom API token with **Zone Read** and **DNS Read**, restricted to
the zone you want to collect. In **Connectors → Add connector**, select
**cloudflare**, then enter the account ID, zone ID and token. Run **Sync now**.
A successful sync records the zone, its DNS records and a `member_of_zone`
edge per record. The collector checks that Cloudflare returns the configured
account before reading any records.

To read every zone the token can list in the account, leave `zone_id` empty and
set the optional field `discovery_mode` to `account`; give the token **Zone
Read** and **DNS Read** on all the zones you want, or on all zones in the
account. Set either `zone_id` or `discovery_mode`, never both. Asset ids are
the same in both modes, so a connector switched between them does not
duplicate or rename anything. Zones the token cannot list are not read. A failed zone
list fails the sync. A zone whose DNS records cannot be read is kept as a zone
asset without records, the other zones are still collected and the sync is
marked partial, so nothing is retired because of it.

For a CNAME, inspect the target and the reported `proxied` flag. These
describe DNS configuration. Determining who can reach the application also
requires its Access policy, tunnel routes and origin configuration, which the
optional collections below add. TXT payloads are omitted because they can
contain verification secrets. DNS removal is subject to existing asset
freshness expiry. The connector does not issue retirement proofs.

A CNAME to a third-party platform that can be claimed (for example GitHub
Pages, Heroku or Netlify) gets the same subdomain-takeover checks as Route 53 and
Cloud DNS records: `cloudflare-dns-cname-takeover-risk` and, for wildcard
records, `cloudflare-dns-wildcard-cname-takeover-risk`. Those are
candidates by pattern; the enrichment sweep resolves the target and raises a
record whose target no longer exists. A record that points at an AWS target
(a public IP, a load balancer, an S3 bucket or a CloudFront distribution) is
joined to the inventory of the AWS accounts Vulngraph reads instead: it passes
while the target exists, fires when it is gone, and is unknown when no
connected account holds or held it. A zone whose DNS read failed is marked
`records_read: partial`.

### Cloudflare Access applications

Set the optional connector field `include_access_apps` to `true` and grant
**Access: Apps and Policies Read** at both scopes: for each zone read, and for
the account (an account-scoped permission, like Cloudflare Tunnel Read below).
The collector reads each zone's Access applications, the account's Access
applications and each application's policies on every sync, and keeps an
application listed at both scopes once, under its zone-level asset id.
Applications created at account level, which a zone's list does not show, are
stored as `cloudflare:access_app:<account-id>:<application-id>` with metadata
`scope` set to `account`. A denied or incomplete zone application list fails that sync
(in account discovery it marks the sync partial and skips that zone). A denied or
incomplete account-level list marks the sync partial, so a token that predates the
account permission keeps syncing; grant it to see the account-level applications.
Leave the field empty to run the DNS-only collector with its existing permissions.

Query assets of type `cloudflare_access_app` for the application ID, name, zone
and configured public destinations. Each destination retains its URI and
explicit path overrides, such as a public `/health/*` exception. Current
destination configuration takes precedence over deprecated domain fields.

The `policies` metadata lists the application's policies in precedence order.
Each entry has the decision (`allow`, `deny`, `bypass` or `non_identity`, which the dashboard calls Service Auth) and the kinds of selector in its include, exclude and require
lists, such as `everyone`, `email_domain` or `group`. Email addresses, IP ranges,
token identifiers and approval settings are not stored. A selector kind the
collector does not model is recorded as `unmodeled`. Three checks read it:

| Check | Fires when |
| --- | --- |
| `cloudflare-access-bypass-everyone` | A `bypass` policy includes `everyone` with no exclude or require selector. |
| `cloudflare-access-allow-everyone` | An `allow` policy includes `everyone` with no exclude or require selector. |
| `cloudflare-access-no-policies` | The application has no policies (Cloudflare then denies all requests, so this is hygiene, not exposure). |

If one application's policies cannot be read (a denied read, a malformed
response, or a count that disagrees with the application's own policy list), the
asset is stored without `policies`, the sync is marked partial, and the three checks
report unknown for it rather than clean. An `unmodeled` selector in the exclude
or require list of an `everyone` policy likewise leaves the result unknown. These observations describe configuration; effective user access
also depends on origin-side controls.

### Cloudflare Tunnels

Set the optional connector field `include_tunnels` to `true` and add an
account-level read permission to the token: **Cloudflare Tunnel Read** (account
scope; the zone-restricted token above is not enough). The collector lists the account's
non-deleted tunnels as `cloudflare_tunnel` assets with their ID, name, `status`
(`healthy`, `degraded`, `down` or `inactive`) and `config_src`. For a tunnel
managed remotely (`config_src` of `cloudflare`) it also reads the configuration and
stores `ingress`: each public hostname rule's hostname, path and origin service,
with any credentials in an origin URL removed. A locally managed tunnel keeps its
ingress in a file on its host, so it has no `ingress` metadata. A failed list
fails the sync; a failed configuration read leaves that tunnel without `ingress` and marks
the sync partial. Connector addresses are not stored.

A DNS record that CNAMEs to `<tunnel-id>.cfargotunnel.com` gets a `dns_points_to`
edge to that tunnel when the tunnel is in the inventory. The edge records DNS
configuration. It does not show that the origin is reachable from the internet.

### Which Access application covers a hostname

When both `include_access_apps` and `include_tunnels` are on, each tunnel ingress
rule with a hostname, and each proxied A, AAAA or CNAME record, is matched against
the Access applications' public destinations. The result is stored as metadata, not
as a graph edge: `access_coverage` (`covered`, `none` or `unknown`) and
`access_application_ids`. On a tunnel the fields sit inside each rule of `ingress`; on a
record they are metadata of the record. The ids list every application with a matching
destination, ordered by fewer hostname wildcards, then longer literal path, then id.
That order does not identify which application Cloudflare applies to a given request.
Matching follows
[Cloudflare's rules](https://developers.cloudflare.com/cloudflare-one/policies/access/app-paths/):
a wildcard in a hostname covers one label only, so `*.example.com` covers neither
`example.com` nor `a.b.example.com`.

`covered` means at least one application whose destination matches the hostname covers
all of its paths. It stays `covered` even when another Access list or policy read failed,
because an application that was read is positive evidence. It says an application
exists, not that its policy keeps people out: read the application's `policies` for that.
`none` means no destination of any application matches the hostname, every Access list
and policy read succeeded, and no application kind or destination was skipped as
unmodeled. Everything else is `unknown`: a hostname containing a wildcard (a wildcard
record or ingress rule also serves deeper names than a one-label destination covers),
an application with only a path-limited destination (a tunnel rule's path is a regular
expression, so the join does not compare it with an Access path), a destination the
collector does not parse (a port, a query, two wildcards in one label), an application
whose response carried no routing fields, an application kind such as `ssh` or `vnc` that
can also secure a hostname, and no match when any Access read was partial (a denied
account-level list, a failed zone list, a policy read that failed). In a sync where a
zone's Access list failed, the account-level list is not stored, so an application never
changes its asset id between syncs.

| Check | Fires when |
| --- | --- |
| `cloudflare-tunnel-hostname-no-access-application` | A remotely managed tunnel has an ingress rule with a hostname and an HTTP(S), `unix:` or `unix+tls:` origin, and the hostname is `none`. Low severity: an origin can enforce its own authentication, so it is a prompt to verify, not proof the origin is exposed. |

A tunnel with one `none` hostname fires even if its other hostnames are `unknown`. With
no `none` hostname the check is unknown when the ingress was not read, Access
applications were not collected, a web hostname is `unknown`, or a hostname's service
kind is not recognised. The check skips the catch-all `http_status` rule, `hello_world`,
and the non-HTTP `ssh`, `rdp`, `tcp`, `smb`, `bastion` and `socks-proxy` services.

[Cloudflare Access applications API](https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/applications/methods/list/)
· [Access policies](https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/applications/subresources/policies/methods/list/)
· [Tunnels](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/methods/list/)

## GCP

1. **Grant the collector service account** `roles/viewer` and `roles/iam.securityReviewer` on each target
   project, or once on the folder or organization above them. The full call map, a narrower custom role and the
   optional organization-level role are in [`iam/gcp-cspm-permissions.md`](iam/gcp-cspm-permissions.md).
2. **Choose `auth_mode`.** `ambient` (also the default when omitted) uses application default credentials,
   including GKE Workload Identity. `workload_identity_aws` exchanges the AWS runtime identity;
   `workload_identity_oidc` exchanges a projected Kubernetes token. Both require `workload_identity_audience`
   and can use `service_account_impersonation_url` or `impersonate_service_account`. Set `aws_region` for AWS
   federation or `oidc_token_file` for OIDC when needed. `service_account_json` uses the supplied service-account
   JSON key as a fallback. `impersonate_service_account` can also be used with ambient credentials or the JSON key.
3. **Create the connector.** Provider **gcp**, with `project_id` set to the project to scan. Optional
   `quota_project` selects the quota project; `execute_service_account` names a separate execution identity.
   For discovery of projects under an organization or folder, use **gcp_org** and
   [GCP organization onboarding](onboarding-gcp-org.md).

## Azure

1. **Grant `Reader` on each subscription**, plus the read-only Microsoft Graph application permissions for the
   Entra ID checks. [`iam/azure-permissions.md`](iam/azure-permissions.md) lists every call and what is
   unknown without each grant. Do not grant `Contributor` or any write role. Optional, off by default:
   [VM disk scanning](iam/disk-scan-azure.md).
2. **Choose `auth_mode`.** `ambient` uses the default Azure credential chain (including AKS workload
   identity and VM managed identity). `client_secret` needs `tenant_id`, `client_id` and `client_secret`;
   `client_certificate` needs `tenant_id`, `client_id`, `client_certificate_pem` and, if encrypted,
   `client_certificate_password`. `workload_identity_oidc` needs `tenant_id`, `client_id` and a projected
   token; set `oidc_token_file` when it is not at the default Kubernetes service-account path. When
   `auth_mode` is omitted, configured certificate or secret credentials are selected before ambient.
3. **Create the connector.** Provider **azure**, with `subscription_id` and the chosen identity fields.
   `execute_client_id` and `execute_client_secret` optionally name a separate execution identity. For
   subscription discovery, use **azure_tenant** and [Azure tenant onboarding](onboarding-azure-tenant.md).

## GitHub

Vulngraph reads repositories, workflows, Kubernetes and Terraform files, and code and secret scanning alerts
through a GitHub App you own.

1. **Create the App** under Settings → Developer settings → GitHub Apps → New GitHub App. Give it only the
   read-only repository permissions in [`iam/identity-and-code-connectors.md`](iam/identity-and-code-connectors.md#github-app):
   Metadata, Contents, Administration, Code scanning alerts and Secret scanning alerts, all read. Grant no
   write permission and no Dependabot alerts permission. Pull requests: read is optional, only for agents
   that link a code-fix pull request (`link_pull_request`). No
   organization or account permissions are needed for the repository inventory. Optionally add organization
   Administration: read, so Vulngraph can list the other Apps installed in the organization and read the organization's
   two-factor, base-permission and Actions settings; organization Secrets: read, for the age and visibility of
   Actions secrets (names and timestamps, never values); and organization Personal access tokens: read, for the
   inventory of fine-grained tokens. An organization owner must approve each one. Without them the matching
   settings stay unknown and the organization's asset names the missing permission.
   With repository Administration: read the connector also reads each repository's secret
   scanning, push protection, whether Dependabot alerts are enabled, security policy and deploy keys; the secret scanning read is
   one request per repository, and setting `repo_security_settings` to `off` in the connector configuration
   (any case; no other value turns it off) skips it.
   If the App lacks Code scanning alerts: read or Secret scanning alerts: read, the connector's sync note says
   so ("GitHub App lacks Code scanning alerts: read") and the alerts stay unknown rather than absent. Large
   installations read their SBOMs a bounded batch per sweep, so dependency coverage fills in over several
   sweeps; the note counts what is still unread. See
   [a missing alerts permission](iam/identity-and-code-connectors.md#a-missing-alerts-permission) and
   [SBOM reads and the rate budget](iam/identity-and-code-connectors.md#sbom-reads-and-the-rate-budget).
   A sync that runs out of its collection time budget, its SBOM read budget or GitHub's rate limit is
   `in_progress` (amber), not an error, while every repository it skipped was read in full within 24 hours; the
   connector lists when each repository was last read in full. It keeps the repositories it
   read through every step, names the rest in the note, and leaves their stored rows as the last sync that read
   them saw. Nothing is retired on such a sync. Each sync reads the repositories read least recently first, so
   an installation too large for one budget is read in full over successive syncs. While some repository has
   gone over 24 hours (or since the connector was created) without a full read, the connector is `partial` with
   `partial_cause` `backlog`: coverage is behind, and the remaining repositories are read over the next sweeps.
   A repository whose default branch has not moved costs nothing from the rate limit: one GraphQL query names a
   hundred repositories' trees, an unchanged tree is served from what its last read derived without listing it,
   and the GETs it still sends (its security settings, and its tree when the heads query missed it) carry the
   ETag of their last answer, which GitHub answers 304 without charging the rate limit. A changed repository
   lists its tree once and reads its files in GraphQL batches of fifty. Each sync logs one
   `github: sweep phases` line with every phase's time and requests, and what is left of the REST and GraphQL
   budgets.
2. **Generate a private key** and download the `.pem` file.
3. **Install the App** only on the repositories you want inventoried. The installation id is the number at the
   end of the installation's URL.
4. **Create the connector.** Provider **github**, with `app_id`, `installation_id` and the contents of the
   `.pem` as `private_key_pem`.
5. **Optional, trigger sync from GitHub events.** Set a `webhook_secret` on the connector and add a GitHub webhook to
   `https://<your-host>/api/webhooks/github/<connector-id>` with the same secret
   ([details](getting-started.md#5-keep-the-data-fresh)). A verified delivery requests a sync of this connector.
   Pushes to other branches are ignored because the collector reads the default branch. If queueing fails,
   redeliver the failed webhook after the queue recovers. A 503 means a sync is already running and may have read the repository before the push. Redeliver that event after the sync completes. Scheduled syncs continue independently.

## Okta

1. Create a dedicated Okta user and give it only the **Read-Only Administrator** role.
2. Sign in as that user and create an API token. A token inherits its creator's role, so never mint one as a
   Super Administrator. Okta revokes a token unused for 30 days, and when its user is deactivated.
3. Create the connector: provider **okta**, `domain` (for example `acme.okta.com`) and `api_token`.

## Google Workspace

1. Create a service account and a key. It needs no Google Cloud IAM roles.
2. In the Admin console, under Security → Access and data control → API controls → Domain-wide delegation,
   authorize the service account's client ID for the single scope
   `https://www.googleapis.com/auth/admin.directory.user.readonly`.
3. Pick an admin whose role grants only reading users, not a Super Admin.
4. Create the connector: provider **google_workspace**, `service_account_json` and `admin_email`.

## Kubernetes

AWS connectors can create EKS child connectors through [Automatic EKS discovery](#automatic-eks-discovery).

No credentials are stored. The worker reads the cluster it runs in, using its own service account. Apply the
read-only RBAC in [Kubernetes connector RBAC](../deploy/README.md#kubernetes-connector-rbac), then create a
connector with provider **kubernetes**. A single cluster defaults to the inventory prefix `in-cluster`. For
multiple clusters, set a distinct `config.cluster_name` per cluster and set `config.kube_system_uid` to
the output of `kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'` on that cluster. Bootstrap
accepts the same values through `K8S_CLUSTER_NAME` and `K8S_CLUSTER_UID`. Workers use their local service
account. A shared River queue can dispatch a job to another cluster’s worker; verification rejects that
attempt. There is no cluster-aware dispatch. Without an explicit UID, the first verified listing binds the scope.

The connector lists namespaces, pods, services, service accounts, ConfigMaps, Deployments, StatefulSets,
DaemonSets, Jobs, CronJobs, Ingresses, NetworkPolicies, RBAC roles and bindings, and cert-manager Certificates.
It never reads Secrets. A CronJob is recorded with its schedule, whether it is suspended, its concurrency
policy, and its pod template: the service account, the images and the security context. The pod security
checks judge the template as they judge a running pod, so a CronJob that runs privileged is reported even
between runs. Its edges are its namespace, its service account (when that account was listed), each
image the template pins by digest (an image named only by tag has no digest to link to), and a `controls`
edge to each Job it created. A CronJob list that fails or is refused makes the sync partial, so no CronJob
is retired over it. An install whose collector RBAC predates CronJobs needs `list` on `batch/cronjobs`
added (the chart template and `deploy/kubernetes/eks-remote-collector-rbac.yaml` grant it); until then
every sync is partial.

Each prefix belongs to one connector, including disabled connectors. An existing uncontested connector keeps
its asset IDs. Legacy connectors sharing a prefix report an error before writing inventory or issuing deletion
proofs. Register each affected cluster under a distinct new prefix and verify inventory before removing the
old registrations. Historical rows with ambiguous ownership require operator reconciliation. The upgrade
preserves and quarantines pending deletion proofs from Kubernetes connectors and all pending proofs whose
connector has already been deleted, since the former provider cannot be established. The original connector can recover an already-absent pod even after its hash was pruned. A successful
UID-verified, complete listing of its exact cluster checks the old pod ID against the pods it saw. A pod
still present, a partial listing, or a different connector cannot release the old proof. The normal
deletion limits and multi-connector ownership checks still apply. Other resource types and orphan
proofs stay quarantined until a new attributable observation and subsequent proven departure, or the
proof expires under normal retention. A prefix alone cannot establish a deleted owner's identity.

Stop old workers before applying the migration. A registered scope survives connector removal even
when its config cannot be decrypted. For an unregistered legacy connector with unreadable config,
restore the encryption key before removing it or registering or syncing Kubernetes inventory. Prefixes and ownership
for connectors deleted before this upgrade cannot be reconstructed from their missing config. Review
those historical rows and pending proofs before reusing a prefix.

A replacement connector may reuse a deleted connector’s verified prefix for the same kube-system UID.
A cluster recreated with a new UID needs a new prefix. When a legacy connector was deleted before its UID
could be verified, its prefix stays reserved because historical assets can still carry it. A new connector
deleted before its first collection can release its unused prefix.

### Remote EKS clusters

A Vulngraph that does not run in the cluster, for example on ECS Fargate, reads an EKS cluster with
`config.mode` set to `eks`. Nothing is stored: no kubeconfig and no token. Vulngraph's own AWS identity
(the ECS task role, or IRSA), or `config.role_arn` assumed from it, calls `eks:DescribeCluster` for the
API endpoint and certificate authority and signs a 15-minute token the way `aws eks get-token` does,
renewed before it expires. Before anything is collected, the read is bound to the cluster. TLS verifies
the API server against the cluster's CA, and verification is never skipped. The endpoint must be that
region's EKS domain. The API server's OIDC issuer must equal the one DescribeCluster names. The
kube-system UID is pinned to the prefix as for an in-cluster connector, so a remote and an in-cluster
connector for the same `cluster_name` cannot both exist, and neither can read another cluster under
that prefix.

| Key | Required | Meaning |
| --- | --- | --- |
| `mode` | yes | `eks` |
| `region` | yes | The cluster's region, for example `eu-west-1`. |
| `cluster_name` | yes | The EKS cluster name. It is also the inventory prefix. |
| `cluster_arn` | no | `arn:aws:eks:<REGION>:<ACCOUNT_ID>:cluster/<CLUSTER_NAME>`. When set, the cluster DescribeCluster returns must have this ARN, which pins the account. |
| `role_arn`, `external_id` | no | A role to assume from Vulngraph's identity. Without it, Vulngraph's own identity reads the cluster. |
| `endpoint_allow_cidrs` | no | Private ranges the API endpoint may resolve to, such as the cluster VPC's CIDR. A private address is refused without it. Link-local and metadata addresses are always refused. |
| `kube_system_uid` | no | As for in-cluster. Without it, the first verified listing binds the prefix. |

Below, `<COLLECTOR_ROLE_ARN>` is the role that reads the cluster. It is `role_arn` when set, otherwise
Vulngraph's own role, such as the ECS task role. The values in angle brackets are placeholders.

**1. IAM.** The collector role needs `eks:DescribeCluster` on the cluster, and nothing else in AWS:

```sh
aws iam put-role-policy --role-name <COLLECTOR_ROLE_NAME> --policy-name vulngraph-eks-describe \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"eks:DescribeCluster",
    "Resource":"arn:aws:eks:<REGION>:<ACCOUNT_ID>:cluster/<CLUSTER_NAME>"}]}'
```

With `role_arn`, Vulngraph's own role also needs `sts:AssumeRole` on it, and the role's trust policy must
trust Vulngraph's role (with `sts:ExternalId` when `external_id` is set).

**2. Kubernetes access.** The cluster's authentication mode must allow access entries (`API` or
`API_AND_CONFIG_MAP`):

```sh
aws eks describe-cluster --name <CLUSTER_NAME> --region <REGION> \
  --query cluster.accessConfig.authenticationMode
# if it prints CONFIG_MAP:
aws eks update-cluster-config --name <CLUSTER_NAME> --region <REGION> \
  --access-config authenticationMode=API_AND_CONFIG_MAP
```

Then map the role to the read-only RBAC Vulngraph needs. This is the recommended setup: the collector's
ClusterRole is the Helm chart's, bound to a group.

```sh
aws eks create-access-entry --cluster-name <CLUSTER_NAME> --region <REGION> \
  --principal-arn <COLLECTOR_ROLE_ARN> --type STANDARD --kubernetes-groups vulngraph-collector
kubectl apply -f deploy/kubernetes/eks-remote-collector-rbac.yaml   # with a cluster-admin context
```

[`deploy/kubernetes/eks-remote-collector-rbac.yaml`](../deploy/kubernetes/eks-remote-collector-rbac.yaml)
grants `list` on exactly what the collector reads, and `get` on `/.well-known/openid-configuration`, the
issuer it checks. It grants no Secrets and no write verbs. The EKS managed policy
`AmazonEKSViewPolicy` can be associated as well (`aws eks associate-access-policy --cluster-name
<CLUSTER_NAME> --region <REGION> --principal-arn <COLLECTOR_ROLE_ARN> --policy-arn
arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy --access-scope type=cluster`). It is not
enough on its own: it lacks the RBAC objects and the issuer document. Without the group binding, the sync
fails with the refused read named. A cluster still on `aws-auth` can map the role to the same group
(`groups: [vulngraph-collector]`) instead of an access entry.

**3. Network.** Vulngraph must reach the API endpoint on 443, and connects directly, without a proxy.

- **Public endpoint:** allow Vulngraph's egress address, for example the NAT gateway's:
  `aws eks update-cluster-config --name <CLUSTER_NAME> --region <REGION> --resources-vpc-config
  endpointPublicAccess=true,publicAccessCidrs="<EGRESS_IP>/32"`.
- **Private endpoint:** run Vulngraph in the cluster's VPC, or in one routed to it (peering, Transit
  Gateway) that resolves the endpoint's private DNS. Allow 443 from Vulngraph's security group:
  `aws ec2 authorize-security-group-ingress --group-id <CLUSTER_SECURITY_GROUP_ID> --protocol tcp
  --port 443 --source-group <VULNGRAPH_SECURITY_GROUP_ID>`. Set `endpoint_allow_cidrs` to the
  cluster VPC's CIDR. Without it, the private address is refused.

**4. Create and test.** Create the connector (Settings → Connectors → kubernetes, Access "EKS"), or:

```sh
curl -X POST https://<VULNGRAPH_HOST>/api/connectors -H 'Content-Type: application/json' -b <SESSION> \
  -d '{"type":"kubernetes","name":"<CLUSTER_NAME>","config":{"mode":"eks","region":"<REGION>",
       "cluster_name":"<CLUSTER_NAME>","cluster_arn":"arn:aws:eks:<REGION>:<ACCOUNT_ID>:cluster/<CLUSTER_NAME>"}}'
```

**Test connection** on the connector card (`POST /api/connectors/{id}/test`) runs four steps in order:
the AWS identity, DescribeCluster, the API server's TLS and issuer, and a namespace listing. Each step
names its cause on failure.

A sync never reads a failure as an empty cluster. Each of these fails with its cause named, and no
deletion proofs are issued:

- no access entry for the role;
- an endpoint that is private, refused or not admitted;
- a certificate that does not verify;
- an issuer that does not match;
- a token rejected mid-sync.

A refused best-effort read, such as roles behind a missing grant, makes the sync partial instead. The
note names each refused resource, and nothing outside what was read is retired. The sync note and
health show the same cause in the UI, in `GET /api/connectors` and in MCP `list_connectors`.

### Managed clusters a Kubernetes connector does not cover

The AWS, GCP, Azure and Oracle Cloud connectors inventory EKS, GKE, AKS and OKE clusters, but they do not
read inside a cluster. Its workloads, pods, RBAC and images come only from a Kubernetes connector: one
in-cluster, or for EKS one in [remote mode](#remote-eks-clusters) (`config.mode` `eks`). GKE, AKS and OKE
clusters are read only in-cluster. A cluster no Kubernetes connector covers has no workload inventory, and
Vulngraph says so rather than showing it as empty.

A managed cluster is covered only when all of the following hold, whichever mode the connector runs in:

- the `k8s_cluster` asset a Kubernetes connector wrote is the same physical cluster: its OIDC issuer equals
  the EKS cluster's `oidc_issuer`, or for GKE its issuer names the `gke_cluster` asset;
- that connector owns the asset's scope (`cluster_name`) and verified the same kube-system UID;
- the connector is enabled and its last sync is healthy (not failed, partial, stale or interrupted);
- its last listing of the cluster is less than 48 hours old.

A `cluster_name` that matches the cloud cluster's name proves nothing on its own. AKS and OKE clusters
cannot be matched to a Kubernetes connector yet, so they always read as not covered. Otherwise the
cluster's coverage reads one of:

- **no Kubernetes connector for this cluster**: create a Kubernetes connector for it, in remote mode for
  an EKS cluster or with a Vulngraph worker in the cluster and the read-only RBAC above;
- **connector present but last listing failed or partial**: fix that connector's sync;
- **connector disabled**: enable the connector.

Coverage is derived on every read, never stored. The asset page of an uncovered cluster shows a banner, the
Connectors and Posture pages list the uncovered clusters, and the cluster's unmeasured blast radius says its
workloads were not read either. `GET /api/assets/kubernetes-coverage`, MCP `get_asset_context`
(`kubernetes_coverage`) and `list_connectors` (`uncovered_clusters`) return the same rows.

## Oracle Cloud Infrastructure

By default an OCI connector inventories **one compartment in one region**. It reads Object Storage bucket configuration, Compute instances and their VNIC networking evidence, Kubernetes Engine (OKE) clusters, and the posture settings that the CIS Oracle Cloud Infrastructure Foundations Benchmark checks: block and boot volumes, file systems, subnets, security lists, network security groups, Vault keys and service logs. In this mode, two compartments in two regions require four connectors if you want all four combinations. Selecting the parent compartment does not enumerate its children. For pods or workloads inside OKE, configure the Kubernetes connector separately.

### 1. Grant the inventory reader access

Create a dedicated OCI IAM user and group, add the user to the group, and register an RSA API signing public key on the user. Save the API key configuration snippet. It contains the tenancy OCID, user OCID and fingerprint. Keep the matching private key for the Vulngraph connector. [Oracle API signing key setup](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm)

For a target child compartment, create the following policy in the tenancy or an ancestor of that compartment. Replace both placeholders with OCIDs. Repeat for each compartment you intend to inventory.

```text
Allow group id <group_ocid> to read buckets in compartment id <compartment_ocid>
Allow group id <group_ocid> to read instances in compartment id <compartment_ocid>
Allow group id <group_ocid> to read vnic-attachments in compartment id <compartment_ocid>
Allow group id <group_ocid> to read virtual-network-family in compartment id <compartment_ocid>
Allow group id <group_ocid> to inspect clusters in compartment id <compartment_ocid>
```

If networking resources reside in another compartment, authorize the read there as well. A failed VCN read preserves base inventory and marks the sync partial. The bucket reader calls both ListBuckets and GetBucket. Compute ListInstances requires INSTANCE_READ. OKE ListClusters requires CLUSTER_INSPECT. Looking up the signing tenancy’s own Object Storage namespace needs no additional grant. [Object Storage permissions](https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/objectstoragepolicyreference.htm) · [Compute permissions](https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/corepolicyreference.htm) · [OKE permissions](https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/contengpolicyreference.htm)

#### Posture reads

Each posture read needs its own grant. Add these for the same compartment. A denied read leaves the setting it backs unknown, marks the sync partial, and logs `OCI posture incomplete` with the family name.

```text
Allow group id <group_ocid> to inspect volumes in compartment id <compartment_ocid>
Allow group id <group_ocid> to inspect file-systems in compartment id <compartment_ocid>
Allow group id <group_ocid> to use network-security-groups in compartment id <compartment_ocid> where request.permission = 'NETWORK_SECURITY_GROUP_LIST_SECURITY_RULES'
Allow group id <group_ocid> to inspect vaults in compartment id <compartment_ocid>
Allow group id <group_ocid> to read keys in compartment id <compartment_ocid>
Allow group id <group_ocid> to inspect log-groups in compartment id <compartment_ocid>
Allow group id <group_ocid> to inspect compartments in tenancy
```

Volumes and boot volumes both need `inspect volumes`. Security lists, VCNs and subnets are covered by the `read virtual-network-family` grant above. Listing the rules of a network security group is the one network read Oracle gates at `use network-security-groups`. The `request.permission` condition limits that grant to the permission the rule listing needs, so the reader cannot change which VNICs belong to a group; Oracle documents the condition in [Advanced policy features](https://docs.oracle.com/en-us/iaas/Content/Identity/Concepts/policyadvancedfeatures.htm) and the permission in the Core Services reference. Listing availability domains, which boot volumes and file systems are queried by, needs `inspect compartments`. Vault keys need `inspect vaults` and `read keys`, which covers listing keys and key versions. A key can live in a different compartment than its vault, so Vulngraph lists the keys of every vault in every compartment it reads in the region, and `read keys` has to cover each of them. Log groups and their logs need `inspect log-groups`. [Core Services permissions](https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/corepolicyreference.htm) · [File Storage permissions](https://docs.oracle.com/iaas/Content/Identity/Reference/filestoragepolicyreference.htm) · [Vault permissions](https://docs.oracle.com/iaas/Content/Identity/Reference/keypolicyreference.htm) · [Logging permissions](https://docs.oracle.com/iaas/Content/Identity/Reference/loggingpolicyreference.htm)

### 2. Verify the reader and region

With the OCI CLI configured for **that API signing user**, run the following in a shell. Replace the profile, region and compartment. The namespace command checks the signing identity. The next three commands list bucket names and Compute and OKE resource IDs that you can compare with Vulngraph after its first sync.

```sh
export OCI_CLI_PROFILE=VULNGRAPH
export OCI_CLI_REGION=eu-frankfurt-1
export COMPARTMENT_ID='<compartment_ocid>'

NAMESPACE=$(oci os ns get --query data --raw-output)
echo "$NAMESPACE"
oci os bucket list --namespace-name "$NAMESPACE" --compartment-id "$COMPARTMENT_ID" --all --query 'data[].name'
oci compute instance list --compartment-id "$COMPARTMENT_ID" --all --query 'data[].id'
oci ce cluster list --compartment-id "$COMPARTMENT_ID" --all --query 'data[].id'
```

If there is a bucket, verify the detail read too. An empty listing alone cannot exercise this permission.

```sh
oci os bucket get --namespace-name "$NAMESPACE" --bucket-name '<listed_bucket_name>' --query 'data.id'
```

### 3. Add the connector and verify the first sync

In **Connectors → Add connector**, select **oci**. Name it for its compartment and region and enter these values.

| Field | Value |
|---|---|
| `tenancy_id` | `tenancy` from the API key configuration snippet |
| `user_id` | `user` from that snippet |
| `fingerprint` | `fingerprint` from the same registered API key |
| `private_key_pem` | Complete matching unencrypted RSA private key PEM, including the header, footer and line breaks. Paste its contents into the encrypted connector configuration. |
| `region` | Full region identifier used in the CLI commands, such as `eu-frankfurt-1` |
| `compartment_id` | Target compartment OCID used in the CLI commands |
| `namespace` | Exact string returned by `oci os ns get` |

Save the connector, click **Sync now**, and check the run status. Look up a known resource by OCID. A bucket with observed `ObjectRead` or `ObjectReadWithoutList` should have the public-read finding. A stopped VM remains in inventory. Terminated VMs and deleted clusters are excluded from new listings. For OKE, an absent endpoint public-IP field means unknown. A previously observed VM or OKE cluster can be retired when its fully paginated family explicitly reports TERMINATED or DELETED for the same OCID and region. An unavailable compartment, a missing bucket or a moved resource supplies no such proof. Such a resource and its open findings stay in inventory until the asset freshness expiry removes them, and the sync does not log or count them as deletion candidates.

If the sync **fails**, check the signing key, namespace and bucket detail read first. Bucket collection runs before Compute and OKE. If the sync is **partial**, inspect the worker log for `OCI inventory incomplete` and the affected family, then repeat its CLI call. A failed family discards its incomplete pages while successful families remain available.

### Optional tenancy discovery

For one connector to cover the tenancy, set `discovery_mode` to `tenancy` and set `compartment_id` equal to `tenancy_id`. Use a subscribed region for the initial Identity API calls. Leave the mode empty for the default single-scope setup. The API signing user needs tenancy inspection and compartment inspection for discovery. A tenancy-wide reader also needs the three inventory grants above scoped to `in tenancy` to read resources throughout the discovered scopes. Choose the single-scope setup when the reader should only see specific compartments. [OCI IAM permissions](https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/iampolicyreference.htm)

Tenancy discovery also reads the tenancy-wide posture the benchmark covers: IAM policies, users and their credentials, the tenancy password policy, tag defaults, Cloud Guard, compartments, Events rules, Notifications subscriptions and the resources in the root compartment. Add these grants, and scope the posture-read grants above `in tenancy`:

```text
Allow group id <group_ocid> to read users in tenancy
Allow group id <group_ocid> to inspect groups in tenancy
Allow group id <group_ocid> to inspect policies in tenancy
Allow group id <group_ocid> to inspect authentication-policies in tenancy
Allow group id <group_ocid> to inspect tag-defaults in tenancy
Allow group id <group_ocid> to read cloud-guard-config in tenancy
Allow group id <group_ocid> to read cloudevents-rules in tenancy
Allow group id <group_ocid> to inspect ons-subscriptions in tenancy
```

`read users` covers listing users and reading their API keys, auth tokens and customer secret keys. Listing group members needs `inspect users` and `inspect groups`. `inspect policies` returns statements. `read cloud-guard-config` covers the Cloud Guard configuration read that returns its status and reporting region; it is read-only, and Oracle documents `inspect` and `read` for this read inconsistently, so grant `read`. Without it, controls 4.14 and 4.15 stay unknown. Listing Events rules needs `inspect cloudevents-rules`, and the rule detail that shows whether a rule notifies a topic needs `read`. The connector never reads secret key material, auth token values or log content. These reads produce the `oci_tenancy` settings asset and one `oci_user` asset per active IAM user. [IAM permissions](https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/iampolicyreference.htm) · [Events permissions](https://docs.oracle.com/iaas/Content/Identity/Reference/cloudeventspolicyreference.htm) · [Notifications permissions](https://docs.oracle.com/iaas/Content/Identity/Reference/notificationpolicyreference.htm) · [Cloud Guard policies](https://docs.oracle.com/en-us/iaas/cloud-guard/using/policies.htm)

The connector reads ready region subscriptions and all pages of the active compartment subtree, including the root in its inventory plan. It reads up to four region and compartment pairs at a time. A discovery error fails the sync. An inaccessible inventory scope makes the run partial if another scope succeeds. Check the worker log for the affected scope or family. More compartments and regions increase collection time; tenancy-scale latency has not been measured. Discovery runs on ordinary refreshes. Each Oracle Events relay still filters one configured compartment; deploy rules in the intended regions and compartments for event coverage.

### Optional event-driven refresh

Periodic inventory works without an Oracle Function. On a build with the connector change-event receiver and OCI relay, configure an OCI Events rule in the same region and compartment and route it to the relay Function. Set `VG_OCI_COMPARTMENT` to the compartment OCID, `VG_ORIGIN` to your Vulngraph HTTPS origin, `VG_CONNECTOR_ID` to this connector’s UUID and `VG_CHANGE_SECRET` to its configured `change_event_secret`. Each connector needs its own destination mapping. Follow the [relay setup and event selection guide](https://github.com/vulngraph/vulngraph/blob/2794060/docs/connector-change-events.md#oracle-cloud-infrastructure) for deployment.

To verify delivery, make an authorized, reversible change to a test resource, such as renaming a test VM. Check the Function invocation, then the connector’s subsequent successful sync and the VM’s new name under the same OCID. An HTTP 202 acknowledges queue acceptance. Keep periodic reconciliation enabled for missed events.

## Declare an environment

Each connector card has an **Environment** section. An admin can declare prod, staging or dev for the
whole connector, and for single accounts (one `account=prod|staging|dev` line per AWS account, GCP
project or Azure subscription). An account entry wins over the whole-connector value, and an `aws_org`
child account uses its own declaration first, then its organization's. The next sync stamps the
declaration on every asset the connector collects, and the findings on those assets are re-placed.
A resource's own `env`/`environment`/`stage`/`tier` tag or Kubernetes namespace still wins over a
declaration, except that a declared prod is never talked down: an asset in a prod-declared account
whose own evidence names another stage reads as unknown. Packages and container images take the
environment of the hosts and workloads that run them; an image no workload runs is unknown unless it
is itself tagged prod. Without a declaration, a tag or a namespace the environment stays unknown, which every guard
treats as production; Vulngraph does not guess an environment from a resource or connector name.
The same declaration is `PUT /api/connectors/{id}/environment` (admin session, not an API key).

## Refresh on change

For GCP Pub/Sub, Azure Event Grid or another trusted event consumer, see the [connector change-event guide](connector-change-events.md).

## Check it worked

- The connector shows a recent sync time and health `ok`. Assets appear within a few minutes, and the graph
  follows shortly after. `partial` means the sync finished but its note names scopes it did not read, or three
  syncs in a row were partial; `stale` means no successful sync within 24 hours; `pending` means no sync has
  finished yet; `error` means the last one failed ([connector health](capabilities.md#sync-coverage-and-connector-health)).
- A missing permission is reported as **unknown**, never as passing, so a thin result usually means a missing
  grant. Compare the connector's error against the permission reference for that provider.
- To check an account from the command line before you install anything, use [quick scan](quick-scan.md).

### Automatic EKS discovery

An AWS connector can set `discover_eks` to `true` (default: `false`), or toggle it later from the connector card (`PUT /api/connectors/{id}/eks-discovery`). It creates read-only Kubernetes EKS child connectors for discovered clusters; existing Kubernetes connectors keep their scopes. The child stores an `aws_connector_id` reference and uses the AWS connector's credentials in memory, not a stored copy; discovery manages this reference. For private API endpoints, set `eks_endpoint_allow_cidrs` to the comma-separated CIDR prefixes the worker may reach. An EKS access entry (for example AmazonEKSAdminViewPolicy) and network access to the API server are required. A complete listing disables a child whose cluster disappeared; incomplete listings never do. AWS organization connectors accept the same settings and pass them to their account connectors.
