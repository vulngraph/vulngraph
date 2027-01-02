# Known limitations

Gaps that affect what Vulngraph reports, with what it does about each. Per-feature
limits are in [capabilities](capabilities.md).

- **A container image's deploy state is unknown while a runtime has no workload inventory.** A
  package no workload is found running is `absent` only when every container runtime Vulngraph
  collects has a workload inventory ("absent from every inventoried runtime"). An EKS, GKE or OKE
  cluster with no Kubernetes connector reading it, every AKS cluster (nothing matches one to a
  connector), an ECS cluster whose running images or standalone tasks were not read, and every
  image-packaged Lambda function (Lambda images are not linked to the function) count as unread, so
  the package is scored `unknown` and a known-exploited one keeps its page floor. Coverage is
  estate-wide because an image can be pulled from any account. A cluster is matched to its
  Kubernetes connector by OIDC issuer (EKS) or cloud cluster ID (GKE). An inventory source counts
  only while seen in the last 48 hours, the life of the edges it vouches for. A runtime is
  treated as deleted only when it fell more than 7 days behind the newest of its type, connector, account
  and region or a deletion proof exists, so a connector that is down, a revoked account role or a region
  the collector can no longer read never hides a live cluster. Runtimes no
  collector reads cannot be counted as unread: containers on EC2 hosts (Docker), App Runner and
  AWS Batch. An estate running images there can still see `absent` for a package they run. The
  coverage report shows managed clusters against Kubernetes clusters with an inventory. The same
  gap withholds must-fix `contained`: a package in an image is contained only when it is deployed,
  its walk was not cut short and every container runtime has a workload inventory, so a package on
  an inventoried ECS service while an EKS cluster has none is unknown, and so is an image no
  workload runs. A non-distro package is also unknown while any readable repository SBOM is unread.
- **Terraform state ownership of remote modules is medium confidence.** A resource created inside a
  module fetched from git or a registry has no `resource` block in the repo that deploys it, so the repo is
  credited as the deployer, not the author, and the edge says so (`module_source`, `module_ref`,
  `module_path`). Resources in a module the repo does not call are not credited to it, even when a root
  module declares the same `TYPE.NAME`.
- **IaC scanning judges what one repository declares.** Modules from a registry or git are
  not fetched, Helm charts are not rendered (a templated manifest is a coverage gap that keeps the
  repository's IaC findings open), and CloudFormation, Bicep, Pulumi and CDK are not read. Only
  `terraform.tfvars` and `*.auto.tfvars` are loaded; a `-var-file` is a per-run choice. A setting
  applied from another repository or by hand is invisible, so an IaC finding can fire where the
  live resource is compliant. A module directory no file in the repository calls is judged on
  its variable defaults, as if applied as a root module, so a reusable module meant for other
  repositories can raise findings its callers would not. Kustomize directories are not rendered
  and count as a gap, like Helm charts. A repository whose Terraform evaluation exceeds the
  per-scan budget is scanned partially and its Terraform findings stay open. A value with more
  than 1,000 elements, a `try` that would fall back (Terraform takes the fallback; the scanner
  cannot tell its own limits from a real failure) and a `can` that would be false are unknown, and
  `index` is not evaluated. A repository's Terraform is scanned in a sandboxed child process with
  CPU, memory and time limits: more than 4 MiB of Terraform, a file nested more than 256 levels
  deep, or a scan that exceeds a limit (a very large repository can) leaves the Terraform scan
  partial, raises the `iac-terraform-scan-incomplete` coverage finding, and closes nothing. After a
  failed scan the module directories that pass are scanned without the ones that fail, with every
  variable unknown, so what reads a variable there is undecided until the next complete scan. The
  worker sets aside 20% of its memory limit for these scans; at a 4Gi limit one runs at a time
  with a 563 MiB budget (an 819 MiB hard ceiling).
  `*.tf.json` configuration is not evaluated. Terraform resources
  whose type has no translator are not judged,
  and Terraform state drift (`declared_not_live` for a state resource with no live asset) is
  not reported.
- **Lateral reachability inside a network is partial.** The security-group path queries
  (`lateral_movement_via_sg`, `databases_reachable_from_internet`) follow AWS ingress rules that
  name a security group, including a group naming itself. Sharing a security group is not a
  path, and these queries do not treat it as one. Ingress rules whose CIDR covers another
  instance's private address, network ACLs, and Azure NSG and GCP firewall paths to datastores
  are not modelled, so the queries can miss real paths. Blast radius and risk propagation still
  walk security-group membership both ways, so they can count members of one group that cannot
  reach each other: an upper bound, not a path.
- **Blast radius follows attacker steps the graph engine loads.** Every view walks the same
  edges: ownership (`owns`), IaC declaration (`defined_in`), network containment (VPC, subnet,
  zone), peering, a principal's attached policies and a pod's containers are not followed, so
  the engine and ClickHouse count the same reach. No walked relationship leads out of a package,
  a subnet, a cloud account, a data class, an IAM policy, a DNS zone, a Kubernetes role or
  workload controller, a container image, a bucket, a secret or a database, among others, and
  no edge records what an Elastic IP fronts or an Azure identity's role assignments. For those
  types, and for any asset whose walk reaches only sentinels (the internet, every secret, a data
  class), the blast radius is reported unmeasured with the reason, never as 0. A package's reach
  is read through `repository_lineage` and its install locations instead. The engine's count
  is not trusted when it may be short (it crossed a node that lost an edge at load, or it
  counted 0): enrichment then walks the asset on ClickHouse, once per finding, and
  `graph_enrich_blast_engine_fallbacks_total{reason}` counts how often.
- **An AWS role's or user's blast radius is a lower bound.** The only edges out of an AWS IAM role
  or user are `accesses_secret`, `can_assume` and `can_escalate_to`, and `can_assume` reaches
  inventoried roles only. The data-plane access its identity policies grant (`s3:*` on a bucket,
  DynamoDB, KMS and the like) and `sts:AssumeRole` grants on roles outside the inventory (another
  account's `arn:aws:iam::*:role/X`) have no edge. So any walk that holds such an identity, the
  role itself or a workload that executes as it, counts at least what it reached, never all of
  it: the asset page and its panel say "at least N" with what is missing, and the API
  (`lower_bound`, `lower_bound_reason`), the finding and asset context, `get_alert_context`,
  `investigate_resource`, MCP `get_asset_context` and the decide prompt carry the same flag. A
  decision's recorded radius for such a resource is shown as a floor too. The score's blast
  factor scores the floor's own count, with no same-account discount, and must-fix never reads a
  floor below its 5-asset threshold as a small blast: a privilege-escalation path is then
  `elevated`, not `routine`. A floor at or above the threshold is real blast and counts as one.
  An isolate or destroy plan on a floor under the verification step's circuit-breaker threshold
  gets a concern and is escalated to a person, since the breaker cannot clear what the walk did
  not model. Azure identities, which carry no such edge at all, are unmeasured instead.
- **Blast radius needs a current correlation sweep.** Correlation never deletes an edge, it only
  re-stamps live ones, and a reader drops an edge 48 hours after its last stamp. When no full
  correlation sweep has completed within that window (or its marker cannot be read), the IAM and
  network edges a walk follows have aged out, so every blast radius (the asset page, the finding
  and asset context, `get_alert_context`, MCP `get_asset_context`, the score's blast factor and the
  must-fix blast axis) is unmeasured with the reason, never 0; the asset page's walk answers 503.
  So is the blast radius, and the graph reach, of an asset first seen after the newest sweep's
  inventory view (with a 32-minute margin for a sync's write), which no sweep has correlated yet.
  It clears at the next full sweep. While it lasts, a privilege-escalation path that would be
  `routine` for want of a blast radius is `elevated` instead. During a correlation outage such a
  finding is retried every 2 hours, not every 30 minutes, so after correlation recovers its blast
  radius can take up to 2 hours to be measured again. A decision whose only change is its blast
  walk keeps its cached plan and is neither recorded nor notified for the outage; a gate or memory
  change made meanwhile is recorded when the walk is measured again. An exposure tier that reads
  unknown only because no exposure sweep is fresh is treated the same way, and so, at any time, is
  a known asset collected again since the sweep's view (unknown until the next sweep); an exposure edge drawn
  or gone during the outage is reasoned again.
- **Blast radius depth is per seed type.** Every view walks 2 hops, or 3 for a Kubernetes pod or
  workload, whose pods reach their cloud role through a service account (pod, service account,
  role, resource); a service account itself walks 2. Reach beyond that depth is not counted, and
  a walk stops at 500 nodes (reported truncated, a lower bound) without preferring identity
  edges over others. A workload controller's own row carries no identity, so the asset page and
  `investigate_resource` read its reach through its pods.
- **Internet exposure is "confirmed" only at the network layers Vulngraph reads.** An EC2
  edge marked `public_access=confirmed` means a public address, a security group rule open to
  the internet on that port, and an observed public route. An unread route or security-group
  inventory retains possible exposure; it does not establish a confirmed route. AWS
  network ACLs are collected and graded on their own (`aws-nacl-world-open-admin-port`), but
  reachability does not apply them, so an instance whose subnet ACL denies the port is still
  shown as confirmed exposed. GCP firewall findings describe the classic rule configuration. VM edges also
  use supported rules from regional effective-firewall reads. Unread host projects,
  advanced selectors and ambiguous ordering across multiple hierarchy levels leave
  the endpoint at possible exposure.
- **"Contained" needs a recent exposure sweep.** The graph reach walk calls a node
  unreachable (must-fix `contained`) only when a full exposure sweep completed within the edge
  freshness window, the same evidence the asset exposure tier needs. Without one every node the
  walk did not reach is unknown, and that holds while the graph is served as well as when it is
  built: once the sweep behind the served graph is older than the window, every node it did not
  reach is served as unknown until a rebuild. A failed full correlation sweep queues that rebuild,
  so the rebuilt graph's own rows (explore and Cypher) degrade too. A node whose own metadata claims exposure that no edge draws is
  unknown too, and so is a node first seen after the sweep's inventory view. One gap remains:
  the exposure tier also reads unknown for an existing asset whose row was re-written after the
  latest sweep's view (a re-collected asset), while the walk, which reads first-seen times but not
  row write times, keeps its earlier answer until the next sweep evaluates it.
  A node that only claims exposure in its own metadata reads unknown but is not a seed of the walk,
  so a node reachable only through it can still read unreachable.
- **Managed exposure is "possible" until a path evaluator exists.** Load balancers (by
  scheme), ECS services (by public IP assignment), Azure web apps, application gateways, load
  balancers and public IPs, and GCP forwarding rules mark exposure from configuration alone, so
  they carry `public_access=possible`: their security groups, listeners and routes are not
  evaluated as a path. An edge or asset with no tier is also possible, never confirmed.
  The asset list filter `exposed=true` is unchanged and matches an exposed_to_internet edge of
  any tier, while the graph `exposed` flag and `exposure_tier = confirmed` mean confirmed only.
- **EKS Pod Identity associations are not collected.** A workload's IAM role is read from
  IRSA (the `eks.amazonaws.com/role-arn` ServiceAccount annotation) and GKE Workload Identity
  only. A pod whose role comes from an EKS Pod Identity association gets no `ExecutesAs` edge
  to that role, so attack paths and blast radius stop at the pod, and CIS EKS 5.2.1 is listed
  as missing. This is about the clusters Vulngraph scans; running Vulngraph itself with Pod
  Identity (the default in [AWS org onboarding](onboarding-aws-org.md)) is unaffected.
- **An IRSA trust is tied to its cluster only when a collected cluster states its issuer.**
  A role trusting an EKS cluster's OIDC provider is linked to ServiceAccounts of the
  Kubernetes cluster whose own service-account issuer matches; a ServiceAccount in a cluster
  with a different issuer is never linked. When no collected cluster reports that issuer, the
  link falls back to the cluster name and then to a namespace/name unique in the inventory,
  and that `federated_access` edge carries `confidence: medium`.
- **A refused IRSA annotation stops counting up to 48 hours after the trust policy changes.**
  A pod or ServiceAccount annotated with a role whose trust policy was read and does not
  admit it is stored as a `claims_identity` edge, which no reach, blast-radius or risk
  computation follows. Edges are never deleted, only left to age out, so when a trust policy
  is tightened (or read for the first time) the earlier `executes_as` edge keeps counting
  for up to 48 hours beside the new claim. The claim is stored in ClickHouse only
  (`graph_edges`, with its `basis` and `confidence`): it is not loaded into the graph
  engine, so graph exploration, Cypher and the asset page do not show it.
- **A Kubernetes workload's investigation walks at most 5 of its pods.** Its blast radius is the union
  of what those pods reach (the 5 lowest pod ids), and `pods_total` and `pods_truncated` say when more
  exist; the reach and the image findings are then a lower bound. Pods are found by owner in the
  workload's namespace, up to 1,000 pods read; a larger namespace leaves the reach unknown.
- **A workload's internet exposure checks the edges of the workload, its walked pods and up to 10
  ingresses and services leading to it.** Only `exposed_to_internet` edges count, graded
  `confirmed` or `possible`; NetworkPolicy, mesh policy, and routes through other kinds (a gateway or
  an unselected Service) are not considered. A cut walk, unwalked pods or unchecked routes leave
  `exposure_known` false, and `none` is stated only when every read completed.
- **A workload's image findings read at most 500 packages.** A larger set is reported not measured;
  a partial reach makes the count a lower bound (`image_findings_count_at_least`). The bundle lists
  the 5 highest scored, each with its suppression standing, and the total counts suppressed findings.
- **Graph capacity depends on the workload.** The production correlator uses bounded
  source replay and output rather than the former 600,000-asset refusal. A million-asset
  mixed/native run passes its recorded checks, but uses swap and does not establish every
  estate size. The graph still rebuilds when the topology digest changes, and non-critical
  bulk relationships have per-type and combined load caps. See
  [graph loading boundaries](architecture.md#current-state). Workload definitions and profiles are in [`docs/performance/`](https://github.com/vulngraph/vulngraph/tree/main/docs/performance) in the repo.
  Each staged correlation rule holds its complete context within a 16 MiB budget. Identity policy
  documents are dropped from that context, and the three rules that read them (`can_assume`,
  `iam_effective_permissions`, `secret_access`) page their principals instead, so a large IAM estate
  no longer exceeds it. A rule that still does fails the whole sweep, which publishes nothing and
  names the measured size and the budget in the worker log; blast radius and reach then read
  unmeasured as above until a sweep completes.
- **Image source-commit matching is bounded.** OSV commit matching needs a valid manifest
  `org.opencontainers.image.revision` annotation (40- or 64-character hex) or a 40-character hex
  commit tag, and matches only advisories with OSV `GIT` ranges. It does not establish the source
  of images without either. CVSS v4.0 vectors are scored using base metrics; threat and environmental
  metrics do not change the base score. Incomplete or invalid vectors are not scored.
- **Image extraction caching is bounded.** Only complete verified extractions are cached by image
  digest and extraction fingerprint. An incomplete extraction or cache miss is read again; advisory
  queries still run on cache hits.
- **A VM package with no source name is matched by its binary name.** SSM Inventory and GCP OS
  Config report Debian and Ubuntu packages without their source package, so OSV is asked by the
  binary's name. An advisory is kept for such a package only when the distribution's record lists
  the installed version for that name (an entry listing no versions is kept), so a binary is not held
  against an unrelated source of the same name. An Ubuntu backported kernel (`~24.04` in its version)
  is asked by its real source (`linux-aws-7.0` and the like) for a fixed table of flavours; any other
  binary stays a lower bound, and the package keeps its no-source-name gap either way, so a name that
  matches nothing never reads as clean.
- **Debian testing and sid are matched by codename.** They carry no `VERSION_ID`, so the release is
  read from `VERSION_CODENAME` (buster to forky). An unknown codename falls back to every Debian
  release's advisories, which can over-report but never reads as clean.
- **A distribution data notice with no CVE is informational.** Timezone-database, CA-bundle and
  `distro-info-data` refreshes that name no CVE are severity info with `data_notice` set. Only those
  exact notices qualify: one the vendor files as a security update keeps its severity.
- **A cross-account role trust is exempted only for accounts the estate is known to operate.**
  `aws-iam-role-cross-account-no-external-id` skips a trusted account that an enabled AWS connector
  reads or that the organization's member list (read in full) names. Any other trusted account still
  fires, and the finding says whether it is a third party or of unknown ownership
  (`trusted_account_ownership`).
- **A large AWS account can still hit its scope or run budget.** AWS syncs split into per-region and
  global scope jobs (up to six in flight per connector under a 45-minute run budget; [ADR 117](adr/117-per-scope-sync.md)).
  Scopes that do not finish within the budget are reported unread and lead the next sync, so until
  then their inventory stays at the last sync that read them. A region the collector's network cannot
  reach is skipped and stays unread until the network allows it.
- **An assume-chain privilege escalation can stay unknown.** `aws-privesc-15` and `-16` are proven
  only toward a principal known to be admin whose trust admits the holder without a condition.
  A path is refuted only when every role it reaches was read in the holder's own account, has no
  escalation path of its own and grants nothing the holder lacks, and, for a pattern grant, that
  account's roles were listed in full; a grant over `arn:aws:iam::*:role/...` reaches accounts whose
  roles were never listed, so it stays `unknown`, held at `elevated`, with what was not measured named. Refutation compares identity and boundary grants: a resource policy
  that names the target role directly is not read, as it is not for any privilege tier.
- **The people count is a lower bound under SSO or SAML.** People who sign in through Identity Center
  or a SAML provider are counted only when the directory behind that sign-in is collected:
  Identity Center's users for SSO, and for a SAML provider the directory `IDENTITY_SAML_DIRECTORIES`
  maps it to. Otherwise the Identity page and `get_identity_summary` report the count as unknown.
- **Disk scanning reads only part of a VM, and reports what it could not read as unknown.** It reads
  the boot volume of a Linux VM, on ext2/3/4 or XFS under an MBR or GPT table, and nothing else: no
  LVM, RAID, btrfs, ZFS or Windows disks, no encrypted volume without its key, no ext4 or XFS feature
  the readers do not handle (inline data, bigalloc, realtime volumes), and no data volumes. The journal is
  not replayed, so a snapshot taken mid-write can show slightly older package state. It reads OS
  package databases, and with `DISK_SCAN_CONTENTS=on` also the language packages it finds (npm
  `node_modules`, PyPI `dist-info`/`egg-info`, RubyGems specifications, Go binaries); with that
  switch off, a VM can read as having no known OS package vulnerabilities while its application
  dependencies are unscanned. Docker images the engine holds are listed from its image index and scanned by the image
  sweep when they have a registry digest; locally built images, other engines (containerd, Podman, CRI-O)
  and a stopped or removed container's state are not covered, and the list is images held, not images running.
  Language packages inside the disk's own container layers, and those
  past a bound, are not listed, and a walk that hit a bound says so. A disk it cannot read is a gap (`unsupported_fs`, `unsupported_partition`,
  `encrypted_no_key`, `read_error`, `over_cap`), never a clean result. GCP has no disk reader yet. On
  Azure, `existing_snapshots` mode needs the dedicated disk-scan principal too (a read-only role: snapshot
  read, `beginGetAccess` and `endGetAccess`), because reading snapshot bytes needs a read SAS; AWS and GCP
  `existing_snapshots` need no extra principal. On Azure the scanner pod holds that principal's client
  secret, which does not expire; on AWS it holds only short-lived sessions. A connector can be set to a disk-scan mode while `DISK_SCAN_ENABLED` is off; nothing
  is read until the switch is on ([capabilities](capabilities.md#vm-disk-scanning),
  [threats 17 to 19](threat-model.md)).
- **A package inventory a customer's own agent submits is believed as far as it claims to be complete.**
  Vulngraph cannot check a submitted list against the machine. A fresh `complete: true` inventory
  that omits a vulnerable package is trusted until its `observed_at` is 7 days old or the next
  submission replaces it, so that VM can read as having no known vulnerabilities for up to that window.
  What it does about it: the server, not the agent, decides known-ness (a list that is incomplete, stale
  or on an OS with no enabled advisory source is shown as unknown, never clean), the UI names the scanner
  that made the claim, and the effect stops at the one VM the key named
  ([bring your own agent](iam/byoa-inventory.md), [threat 16](threat-model.md)).
- **A change made while a sync is running can wait for the next scheduled sync.** A signed change
  notification that arrives during a connector's sync is answered with "retry later", because
  that sync may already have read the changed resource. A sender whose retries end before the
  sync does loses the notification. Put a durable queue in front of such a sender; the periodic
  sync is the backstop ([connector change events](connector-change-events.md)).
- **Oracle Cloud posture follows the CIS benchmark with gaps.** Possible instance exposure
  comes from a primary public IPv4, an enabled internet gateway route and an observed
  world-ingress security list or NSG. Secondary addresses, IPv6, ZPR, host firewalls and OKE
  workload exposure remain outside that path. Of the CIS Oracle Cloud Infrastructure
  Foundations 3.1.2 controls, 1.16 (unused credentials) has no check, because the IAM API
  has no last-use time and CIS derives use from audit-log searches that Vulngraph does not
  run, and the controls CIS marks manual are not evaluated.
  Identity domain password policies are not read, so 1.4 reads only the tenancy
  authentication policy; users are listed through the IAM API, and 1.7 cannot see MFA that
  an identity provider or sign-on policy enforces. Network event-rule controls count a rule
  in any connected region, 4.1 does not read the status of the tag definition behind a tag
  default, and 6.2 does not count databases, DB systems or autonomous databases because they
  are not inventoried ([coverage](cspm-coverage.md)). Tenancy-wide checks, flow-log and
  bucket-logging absence, and root-compartment resources need tenancy discovery mode; a
  single-scope connector reports a log as present but never as missing. Listing network
  security group rules needs `use network-security-groups`, which the connecting guide limits with a `request.permission` condition.
- **Cloudflare Access checks read selector kinds, not who is admitted.** A policy is stored as its decision
  and the kinds of selector it uses, so the checks can tell that a policy admits everyone but not
  which people an email-domain or group policy admits. A selector kind the collector does not
  model leaves a check unknown. The hostname-to-application join marks a hostname `covered` only
  when an application's destination covers every path; a path-limited destination, a port or other
  destination the collector does not parse, and a wildcard hostname leave it `unknown`. Neither
  Access coverage nor a tunnel says the origin is reachable from the internet.
- **Only an ECR repository's newest images are scanned.** A repository's newest 20 pushes are
  listed and scanned, at most 500 per region. The repository's `image_coverage` says so: `partial`
  with `images_in_registry` and `images_listed` when older images are left out, `unknown` when its
  images were not read. A finding-free partial repository is not a clean one.
- **Some AWS resources retire while AWS still lists them as going.** A listing that leaves out a
  resource in a terminal-but-not-yet-gone state retires it: an OpenSearch domain marked deleted, a
  Private CA in `DELETED` (still restorable within its restore window), an EMR cluster that is
  `TERMINATING`, and an SSM parameter whose type changed from SecureString (`ssm_parameter` holds
  SecureString parameters only). Each is accepted: none can serve traffic again without a deliberate
  restore, which brings it back on the next sync. A spot fleet in `cancelled_running` is kept, since
  its instances still run.
- **AWS-managed IAM policies are never retired.** An AWS-managed policy is global and owned by no
  account, so no account's listing retires it; it stays until the asset freshness expiry after the
  last account stops attaching it. An organization CloudTrail trail is attributed to the management
  account its ARN names, so filtering a member account's assets no longer lists it.
- **Some AWS resources are never retired by a sync.** KMS keys, SQS queues, EventBridge buses (the
  default bus is not inventoried unless it has a policy), API Gateway REST and
  HTTP APIs, load balancers, WAF ACLs and rule groups, SSM documents, EKS node groups, ECS clusters,
  services and task definitions, AMIs, S3 access points, ECR images and every global resource but
  IAM roles and S3 buckets (IAM users, groups and policies, CloudFront, Route 53) have no deletion
  scope yet: their listing either drops a resource
  when a per-resource read fails, shares an asset type with another collector, or (IAM's AWS-managed
  policies, ECR image digests) has an id other accounts share. A deleted one stays in inventory, with
  its open findings, until the asset freshness expiry.
- **Cloudflare assets are never retired by a sync.** The collector declares no deletion scope, so a zone,
  DNS record, Access application or tunnel removed from Cloudflare stays in inventory until the asset
  freshness expiry. A proxied record's stored `access_coverage` is not refreshed in a sync where its
  zone's DNS read failed.
- **Cloudflare account discovery reads zones one at a time and does not retry HTTP 429.** Per zone it
  makes one request per 100 DNS records, plus, with `include_access_apps`, one Access list request
  and one policies request per application; the zone list adds one request per 50 zones, and
  tunnels add one per tunnel. A very large account (hundreds of zones) can exceed the worker's
  sync deadline or hit Cloudflare's rate limit, and the sync then fails or is partial.
- **An Oracle Cloud resource is retired only when Oracle reports it terminated.** Instances,
  clusters, volumes, boot volumes, file systems, subnets, security lists, network security
  groups and Vault keys are retired when their listing shows Oracle's final state (terminated or
  deleted). A deleted bucket or IAM user, whose listing simply stops showing it, a removed
  compartment or a resource Vulngraph can no longer read stays in inventory, with its open
  findings, until the asset freshness expiry removes it.
- **A note is not checked against the asset or finding it names.** The subject id is stored as
  given, so a note on an id that does not exist is accepted and shown nowhere until something
  with that id exists.
- **Runtime events are samples, not counts.** At most 256 sample rows are kept per workload,
  sensor and hour (8 per rule slot, 32 slots), for 7 days, so a summary gives first and last sampled
  and the distinct hours sampled, never how often a rule fired, and an asset with no events is not
  evidence that its workload is quiet ([runtime events](runtime-events.md)).
- **A runtime events list is capped at 50 rules.** When more exist the REST response says
  `has_more` and the page says so; an investigation carries the 20 most recently seen rules and
  `runtime_events_count_at_least`. The count is then a lower bound, never a total.
- **Host-level runtime events attach to the cluster asset, not to a node.** Vulngraph has no node
  asset for them to attach to.
- **A runtime event for a pod the graph does not hold is unmatched.** It is stored with no asset and
  listed for an admin at `GET /api/runtime-events/unmatched`, not shown on any asset page. A pod
  deleted before its event arrives is unmatched unless Tetragon names its workload.
- **Falco's own HTTP output cannot deliver events directly.** It cannot send an `Authorization`
  header, and Tetragon cannot push over HTTP, so both need a forwarder that can POST JSON with a
  bearer token.
- **An expected mark lapses and covers one rule on one workload.** It lasts at most 365 days (30
  for an agent's proposal), is not shared between workloads or sensors, and does not stop the rule
  being stored or shown. A pod shows the marks set on itself and on its owner workload. Marks that
  cannot be read leave every rule unmarked and the page says so. A list holds at most 50 rules, and
  an investigation carries the first 20 and the chat the first five, with expected rules last, so
  a marked rule can fall outside what the assistant sees.
- **`active_days` counts sampled days.** It is the number of distinct UTC dates among the window's
  168 hour buckets that kept at least one sampled hour. The window can touch 8 dates, and it is not
  a count of events, so a quiet-looking rule is not a rare one.
- **A mark on a workload covers all its pods.** A pod's page sets new marks on its workload. A
  person who needs a pod-only mark sets it on the pod through the API. A pod whose workload is not
  in the inventory takes only its own marks.
- **An agent can suggest a mark only for a rule that has produced an event on that asset**, and not
  for a pod that belongs to a workload. An asset holds at most 200 marks.
- **Expired confirmed marks are kept.** Only unconfirmed suggestions that expired more than 30 days
  ago are deleted, and only when that asset's marks are next written.
- **Typed probe facts exist for Tetragon probe events only.** A Falco card shows the sensor's
  message.
- **The assistant's runtime-signal answer is a model's.** It is told what to report and never to
  recommend marking a critical, alert or emergency rule expected on recurrence alone, but a model can
  ignore its instructions or misread the data; a person decides.
- **Runtime events do not feed scoring.** They never change a risk score, a decision or a
  suppression; Vulngraph does not use "this process ran" as evidence. The opt-in runtime alerts
  (`RUNTIME_EVENT_FINDINGS=critical`) are alert-only findings that every scoring, belief,
  suppression and remediation path refuses ([ADR 103](adr/103-runtime-events-as-alerts.md)).
- **No first-party runtime sensor, file integrity monitoring or behavioural baselining.** Vulngraph
  ships no eBPF agent, watches no files on a node and learns no "normal" for a workload. Those are
  delegated to Falco, Tetragon, Sysdig Secure, GuardDuty Runtime Monitoring and Defender for Cloud,
  whose events and findings Vulngraph imports.
- **Drift detection has known blind spots.** A script run by an interpreter the image ships, or a
  binary started through the image's own dynamic loader, execs a file the image holds and is not
  drift. An executable on a mounted volume is not in the image and reads as drift. A Falco or Sysdig
  event is checked only when it states `evt.type` execve or execveat and `proc.exepath`. Drift is
  unknown, never clean, for an image that was not scanned, was walked only in part or holds more
  than 65,536 executables, and for a container whose status names no image digest.
- **Runtime alerts are deduplicated through the findings store.** Two serve replicas that take the
  same event in the same hour can both send its alert. A runtime alert has no score, so a channel
  with a minimum score above 0 never receives it, and it names no owner, so owner-scoped channels do
  not either.
- **GuardDuty ECS container findings do not join an asset.** GuardDuty names the running task's
  container; the ECS collector models containers from task definitions under their service, and no
  reliable join exists between the two.
- **A Defender for Cloud alert joins only what the Azure connector collects.** An alert on a
  resource type Vulngraph does not collect (an Arc machine, a scale-set instance) keeps the ARM id
  Defender sent, with the ARM type as its resource type.
- **The image secret scan has a scope.** Files over 1 MiB, documentation and test directories and
  the Debian snakeoil key are not searched; a language package manifest is searched, an OS package
  database is not. The rule pack covers about 100 fixed provider formats (prefixed or shaped tokens, keys and
  webhooks) and nothing generic, so a password in a config file, a bare JWT or a high-entropy string
  is not found. VM disks are searched only with `DISK_SCAN_CONTENTS=on`.
- **Agent federation takes a public issuer, exact claims and fresh tokens.** The issuer's discovery
  document and keys are fetched over https from public addresses, so an issuer reachable only on a
  private network cannot be used. Subjects are matched exactly (no wildcards), so a CI system with
  many branches needs one registration each. A workload token issued more than 24 hours ago, or valid for more
  than 24 hours, is refused. The exchange
  rate limit is per client address, so many workloads behind one NAT share it, and it is per `serve`
  replica. A workload token can be exchanged repeatedly until it expires (no `jti` tracking). Identities
  have no settings page yet; manage them over the API. Azure managed-identity tokens (as opposed to
  AKS workload tokens) are not verified to work.
- **The Assets page groups and filters some things a page at a time.** Binary packages of one
  source package and version fold into one row when they are on the same page; a sibling on a later
  page is a row of its own. The environment filter is decided per asset by the classifier, so it
  reads up to 1,000 rows per page in the page's order, and a page it could not fill says so and
  continues on Load more. The risk and finding-count sorts and the KEV, must-fix and risk-band
  filters are cut from the top 2,000 resources with open findings of the type filtered, else the kind
  tab (estate-wide under All kinds), and the page says
  when the ranking stopped there; an asset ranked below them is not in those views even when it
  matches every other filter. Network interfaces are not collected as
  assets, so an interface's secondary addresses are not searchable; an Elastic IP is found by its
  public address and by the private address it maps to.

## Deployment layouts

- **Docker Compose runs one process layout.** One worker takes every lane and holds the graph; there are
  no pools or engine replicas. To split the worker, move to Helm, the ECS module or the VM layout in
  [Self-hosting](self-hosting.md).
- **Engine replicas on a VM need a readiness-aware front end.** `GRAPH_RPC_URL` names one address, so
  several engine replicas need something in front of them that sends traffic only to a replica that has
  built its graph. Helm does this with readiness probes; on VMs without such a front end, keep one graph
  holder.
- **The ECS module cannot check that the image knows the lanes.** It pins an image digest, so it cannot
  tell whether that image reads `GRAPH_LANES`. A release older than 0.1.8 ignores it and runs every lane
  in every task. Move the image first, then add the engine service or pools
  ([Worker pools](../deploy/terraform/aws-ecs/README.md#worker-pools-optional)).
