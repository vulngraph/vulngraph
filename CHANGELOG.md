# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor release may
contain breaking changes; they are called out in its entry.

## [Unreleased]

### Changed
- Connectors carry one `health` verdict (`ok`, `partial`, `stale`, `pending`, `error`, `disabled`) in `GET /api/connectors`, the AWS Organizations accounts read and MCP `list_connectors`. The connectors page chips and status dots, the AWS Organizations panel and Home's "N/M connectors synced" all count with it, so they agree. A sync whose status is ok but whose note reports unread scopes or a missing permission, or a streak of partial syncs, is `partial`, not ok; a disabled connector is counted in no other bucket and left out of Home's ratio. MCP `get_estate_overview` counts `sync_ok` with the same rule and adds `partial` and `stale`.
- The worker capacity state `busy` (every slot in use at its configured cap, work waiting its turn) replaces the `throttled` a full slot pool used to report, and raises no Home banner; `throttled` is now only memory pressure or a concurrency limit tuned below its cap. The status adds `waiting`, the admissions waiting in the worker. The `graph_worker_capacity_state` metric gains the `busy` series.
- Home's fix-now card counts the page score band and now says so ("findings in the top risk band"), linking to that band on the All view; the Findings "Must fix" tab is labelled "Must-fix class", a separate evidence-based set. The Decisions banner's call to action counts the open queue, as Home's verdict card does, and the decision-trail totals read "logged, all time". Home's posture tile shows failing, partially assessed and not assessed controls separately.
- Assets with no provider (packages found in scanned container images) are `unattributed` in `GET /api/assets/summary` and MCP `get_asset_summary`, `?provider=unattributed` lists them, and the Assets page, its CSV export and the asset views label them so.
- Old top-level page paths (`/identity`, `/graph`, `/drift`, `/dspm`, `/domains`, `/cost`, `/findings/:id`, `/assets/:id`) redirect to their page under `/investigate`, keeping the query string, and Not Found keeps the sidebar and links home.
- `GET /api/findings` and MCP `list_findings` take `must_fix_class` (`must_fix`, `elevated`, `contained` or `routine`); `must_fix` is the Must fix tab's set. The `list_findings` description says to page with `next_cursor` to enumerate a whole set.
- A vulnerable package now has a tri-state deploy state (`deployed`, `absent`, `unknown`), decided in one place (`asset.ClassifyDeploy`) and used by the score and the finding context. A package no workload is found running was read as "not deployed" even when the estate has a container runtime nothing inventories. It is now `absent` (absent from every inventoried runtime) only when at least one workload inventory source exists (an ECS cluster whose running images and standalone tasks were read, a Kubernetes connector or a Cloud Run service, seen within 48 hours) and no runtime is unread. Unread runtimes are EKS, GKE and OKE clusters no Kubernetes connector reads (matched on OIDC issuer or cloud cluster ID), every AKS cluster, a Kubernetes connector or Cloud Run service that has gone quiet, ECS clusters whose images or standalone tasks were not read, image-packaged Lambda functions (the Lambda collector now records `package_type`), and any read cut at its 5000-runtime cap. A runtime counts as deleted only when it fell more than 7 days behind the newest sighting of its type, connector, account and region, or has a deletion proof not contradicted by a later sighting, so a down connector, a revoked account role or a region the collector can no longer read (a region-scoped deny, a disabled opt-in region) never hides a live cluster. Coverage is estate-wide, since an image can run in any account. Containers on EC2 hosts, App Runner and Batch are not collected and so cannot be counted as unread.
- Otherwise a package in a container image with no workload found is `unknown`, and the `supply_chain_exposure` source adds 10 points, so a critical package with an unread lineage lands in the pipeline band instead of monitor. Proven absent still adds nothing, and a package with no image lineage keeps the scoring it had. Criticals that were in monitor move into the pipeline band: each is a reasoning job per finding, re-queued on every sweep, and an entry in Start here. Connecting a Kubernetes connector to each cluster brings them back down.
- The known-exploited (KEV) floor on a supply-chain package follows its deploy state: page when deployed or unknown, high when absent. Registry-only images held by a KEV package no longer page when every runtime is inventoried. The enrichment logic version is now v9, so findings re-enrich once after the upgrade.
- `GET /api/findings/{id}` adds `repository_lineage.deploy_state` (`deployed|absent|unknown`) and `inventory_gap`. The coverage report adds the managed Kubernetes clusters and the Kubernetes clusters with a workload inventory.
- New navigation sidebar and themes; phone layout. Every page is now one click away in a left sidebar grouped as Triage, Inventory, Agent and System, replacing the top tabs and the Investigate and Settings sub-menus; groups fold away, the sidebar shrinks to an icon rail (`[` toggles it), and on a phone it slides in from a menu button. The Settings sections (Connectors, Alerts, API Keys and the rest) are entries in that sidebar, and Settings has a new Appearance section. There are three themes, Dark, Light · Vulngraph and Light · Neutral, chosen in the top bar or under Settings → Appearance; the default follows the operating system (Dark or Light · Neutral) and the choice is kept in the browser. Each theme's text and status-badge colours meet WCAG AA contrast, and the graph keeps its look with node and edge labels made legible on light backgrounds. Dialogs, drawers, menus and the assistant panel wrap long text such as ARNs inside their edges, and menus stay on screen. At phone width (390 px) tables drop to their key columns, filters wrap and the page never scrolls sideways.

### Fixed
- MCP `graph_query` gave a blast radius of 185 assets for an EC2 instance that `get_asset_context` and `investigate_resource` gave 4: the question became a two-way, three-hop spec over every edge type, which walked into the shared `internet` node and out to every exposed asset. A spec traversal now shows a sentinel (the internet, the wildcard secret, a data class) but never expands through it, and a blast-radius question about one asset is answered by the blast-radius walk itself (`translation_path` `blast_walk`, with `get_asset_context`'s `blast_radius_*` summary in `blast`). A relationship question the spec seeded by type ("which IAM roles can escalate to another role", which returned all 3,533 roles beside 3 edges) goes to the Cypher path, which returns only the roles in the relationship.
- Catalogue queries read "internet-exposed" as the confirmed tier only (`exposed = 1`), so a possible-tier load balancer, ECS service, API gateway or exposed k8s workload never appeared: the IaC-orphan and zombie load balancer, lateral-movement, exposed-database and repos-deploying-to-exposed-services queries, among 18, returned 0 where the named queries found 43 and 56. They now match the exposure edge at every tier; the two that mean confirmed say so in their title. The NL→Cypher prompt teaches every tier for "exposed" and "internet-facing", and `graph_query` warns when an exposure question's query filters on `exposed`, or a 0.0.0.0/0 question's query does not read the exposure edge's `via` (no edge runs from a security group to the internet).
- `repos-ci-assumes-roles` returned no repository in production although 16 workflow→role edges carried `gh_workflow`. A partial correlate (one connector's sync) re-ran only the rules whose inputs changed, so a repository change re-derived its federated access from the trust policy alone and overwrote the merged `gh_workflow+trust_policy` row. A partial correlate now keeps the stored row's provenance from producers it did not re-run, and fails rather than writing when that read fails; the query also matches a workflow's own `FederatedAccessAsset` link and a provenance part in any position.
- The "Exposure not measured" query said unmeasured reachability appears only on a cold start; a live graph returned 5 and then 50 such nodes. It now lists the real reasons: reached only past the measured depth, an exposure the asset claims that no edge draws, first seen after the exposure sweep, and an incomplete edge read.
- Named query labelling: `blast_radius_deep` returns each entry's reach count beside its id (it ranked by the count and returned only the node) and no longer counts the wildcard secret or a data class as a node reached; `expiring_certs_on_exposed_services` lists expired certificates first with an `expired` flag instead of hiding them, leaves out a certificate whose expiry was not read, and says it is not limited to exposed services (no edge ties a certificate to one), as does the catalogue's certificate query; `high_risk_roles` uses the page band (81), as the catalogue does, instead of 80; every description that names a score says it is the graph risk score, not the worst finding's; and `full_blast_radius_3hop`'s documented Cypher names the walk's own relationships with unlabelled hops, where it ended every hop on `:Asset` and so could not follow `ExecutesAs` or `HasRole`.
- The Posture page made an AWS and GitHub estate read "0% controls passing overall, 0/31, 0 frameworks fully covered, 22 not assessed": 20 of the 22 were GCP, Azure and Kubernetes controls for clouds with no connector, counted as gaps. Such a control is now `out_of_scope` in `GET /api/compliance`, MCP `get_compliance` and the chat tool (`out_of_scope` counts, overall and per framework; `total` still counts it); it never passes. Home's posture tile counts in-scope controls only. Seven of nine failing controls showed no finding, count or fix, because the page joined controls to the top 500 finding clusters by score; a failing control now carries `failing_checks` (check, title, severity, fix and distinct live resources, null when the findings name none) and `failing_resources`, read under the same definition of open as its state. The privilege-escalation control showed "997 instances" (the sum over 23 checks) linking to one check's 96: each failing check now links to its own findings with its own count. The framework chips filtered the rows but not the group headers, which kept counting every control of the family; the check-family grouping is gone, and the page is a scope summary (assessed, stale and why, not connected), failing controls ranked by severity and resources with their fixes, controls that cannot be assessed yet with the reason and what unblocks it, and passing and out-of-scope controls collapsed. Framework chips show coverage counts, not a percentage, and a framework with nothing in scope is not offered ([ADR 093](docs/adr/093-requirement-level-compliance-frameworks.md) amendment).
- An AWS IAM role's or user's blast radius read as a known, small measurement ("blast_radius 1") when the graph models only part of what it reaches. The only edges out of a role are secret access, `can_assume` and `can_escalate_to`, and `can_assume` reaches inventoried roles only, so a role with `s3:*` on a bucket or `sts:AssumeRole` on roles in another account looked as if it touched little. A walk that holds such an identity (the role itself, or a workload that executes as it) is now a lower bound. `GET /api/assets/{id}/blast-radius` (`lower_bound`, `lower_bound_reason`), the finding context (`blast.lower_bound`, `reasoning.blast_radius_lower_bound_reason`), `get_alert_context`, `investigate_resource`, MCP `get_asset_context`, the narrative, the decide prompt and the asset and finding pages all say "at least N" and name what is not modelled: the data-plane access its identity policies grant, and assume grants on roles outside the inventory. The score's blast factor scores the floor's own count, with no same-account discount. Must-fix never reads a floor below its 5-asset threshold as a small blast: such a privilege-escalation path is `elevated`, not `routine`. A decision keeps the flag (`blast_radius_lower_bound`, stored in `reasoning_cache.blast_radius_lower_bound`, migration 00043), so the adjudicator and refine prompts, the decision webhook (`decision.blast_radius_lower_bound`, additive), the decision alert, the Decisions page, the review queue (`GET /api/queue` and MCP `get_review_queue`, `blast_radius_lower_bound`: true when any finding of the cluster is a floor) and the approval email and webhook (`blast_radius_lower_bound`) say "at least N" too. A destructive (isolate or destroy) plan whose blast radius is a floor under the circuit breaker's threshold now gets a CoVe concern and goes to a person, since the breaker cannot clear what the walk could not model. Decisions on such resources are reasoned again once, and findings re-enrich once (enrichment logic version v17).
- The CI-assumed-roles query (`repos-ci-assumes-roles`) left out repositories whose GitHub Actions workflow declares a role that the role's trust policy also admits: every such repository→role edge read provenance `trust_policy`. The two derivations share one `graph_edges` row (it is keyed on source, edge type and destination), and correlation kept whichever rule ran first in full, discarding the workflow's provenance and `workflow_path`; the staged sweep used for large estates did the same. Correlation now merges the two: the edge reads `gh_workflow+trust_policy` (or `gh_workflow+live+trust_policy`) and keeps the workflow's `workflow_path`, `evidence`, `execution`, `coverage` and `condition`. The trust policy stays the edge's base, so an exact grant is never marked `declared`. `repos-ci-assumes-roles` now matches every provenance that starts with `gh_workflow`. The graph rebuilds once.
- `get_graph_stats` (and `GET /api/graph/stats` and the estate overview) counted the seeded `internet` and wildcard-secret sentinel nodes as assets, so `assets + roles + repos` exceeded `node_count` by two. The asset count now leaves the sentinels out.
- MCP `run_cypher` answered only "tool execution failed" for a query that references a parameter, such as a named query copied with its `$id`, `$src_id` or `$org` (`attack_path_check`, `blast_radius`, `full_blast_radius_3hop`, `org_exposed_assets`). The tool takes no parameter values, so it now refuses such a query as invalid params, names every parameter, and says to write each value into the query as a literal.
- Must-fix called a vulnerable package `contained` ("package is deployed but not internet-reachable") when only its image or host lineage had been read, while the finding context said the repository lineage was unread and the exposure unknown: for example a libcrypto3 CVE on an ECS Fargate service with no public IP, with some repository SBOMs not read. A repository that declares a package can deploy it where no scanned image shows it, so `contained` now needs every place the package runs and every deploy path read: the package runs on a workload (an image no workload runs is unknown, not contained), the walk was not cut short, every container runtime has a workload inventory when it ships in an image (a package on an inventoried ECS service is not contained while an EKS cluster has no workload inventory, and the finding context then names that gap and calls the exposure unknown), the runtime lineage found no internet path, and every readable repository SBOM was read. A distro package (`apk`, `deb`, `rpm`, `alpm`) ships only through the images and hosts that run it, so it is still `contained` on its runtime lineage alone, and the reason now says so ("this rests on the runtime lineage …; the repository SBOM lineage is unread"); the finding context then reports its exposure as known, and the lineage summary says what it rests on. Any other package with SBOMs unread has no must-fix class (unknown) instead of `contained`, and a known-exploited one stays `elevated`. The enrichment logic version is now v17, so findings re-enrich once.
- A finding's stored score factors and must-fix reason could keep reporting a measured blast radius (for example "Blast radius 0 reachable assets") for up to 24 hours after its live blast radius had become unmeasured. A re-score already rewrites the factors, `factors_as_of` and the must-fix class and reason, even when only the enrichment version changed (only decide and alert are skipped then), but a finding whose inputs had not changed was not re-scored until the 24-hour freshness backstop, and a correlation sweep going stale did not count as a change. When no full correlation sweep has completed within the 48-hour edge freshness window, the enrichment change check now counts that as an input change, so each finding on a resource is re-scored once and its factors and must-fix reason say the blast radius is unmeasured. An unreadable sweep marker keeps the last state read (so a transient read error during an outage re-scores nothing twice), and fingerprints are unchanged while sweeps are current, so nothing re-enriches on upgrade.
- The graph kept serving an unreached node as measured unreachable (`internet_hops` -1) after correlation stopped. The graph is rebuilt only when a sync is requested, and a failed full correlation sweep requested none, so a build made behind a fresh exposure sweep kept its answer, and must-fix kept reading that node's findings as `contained`, long after the sweep had gone stale. A failed full sweep now requests the graph sync too (an unchanged load set still costs only the read), and the graph remembers when the sweep behind it completed: once that sweep is older than the 48-hour edge freshness window, every node the build did not reach is served as unknown, so must-fix does not call it contained and the reachability factor adds nothing; a modeled path is still served, and the reach-complete gauge reads 0. An asset first seen after the sweep's inventory view stays unknown as before. The graph schema load revision moves, so the graph rebuilds once from ClickHouse.
- A blast radius read as measured when no correlation sweep stood behind it. Correlation never deletes edges, and readers drop an edge 48 hours after its last stamp, so while correlation kept failing a role's IAM edges aged out and it "touched nothing", and an asset added after the last good sweep had no role or assume paths: a blast radius of 0. A blast walk now needs a full correlation sweep completed within the 48-hour edge freshness window whose inventory view was taken after the asset was first seen (allowing 32 minutes for a sync to write it); an unreadable sweep marker counts as none. Otherwise every blast radius is unmeasured with the reason, never 0: `GET /api/assets/{id}/blast-radius` answers 503 with the reason, the finding context (`blast.unmeasured_reason`), `get_alert_context`, `investigate_resource`, MCP `get_asset_context`, the decision's blast radius, the score's blast factor (reported unmeasured, so the finding re-enriches once a sweep covers it) and the must-fix blast axis, where a privilege-escalation path is then `elevated` rather than `routine`. The graph engine's adjacency walk and blast count are held to the same check. The graph reach walk reads an asset first seen after the sweep's view as unknown rather than unreachable. A resource with no asset row is answered as before, never as awaiting a sweep. While no sweep is current, a finding whose only unmeasured source is its blast radius re-enriches every 2 hours rather than every 30 minutes, and during such an outage a decision whose only change is its blast walk reuses its cached plan without recording, notifying or caching it, so the outage costs no LLM call and sends nothing; a finding whose band, KEV status, check, exposure or other context changed meanwhile is reasoned, recorded and notified as usual (the reasoning cache stores the decision fingerprint without its blast part for this, `reasoning_cache.context_fingerprint`, migration 00042; an entry written before it is reasoned again once during an outage). A resource the newest sweep has not reached yet is no outage and is reasoned as usual. The elevated must-fix class an outage can cause never alerts. The check reads the asset's first-seen time from the row enrichment already holds. The enrichment logic version is now v16 and the graph schema load revision moves, so findings re-enrich and the graph rebuilds once.
- The decide prompt and the finding context read a resource with no `exposed_to_internet` edge as not internet-facing, measured, even when no exposure sweep had completed within the 48-hour freshness window, so its edges had aged out of every read. The decide exposure now comes from the asset exposure tier itself (`asset.Service.ExposureAssess`), so the two cannot disagree: with no confirmed or possible edge it is unknown when no exposure sweep is fresh or its marker cannot be read, for a type no exposure rule evaluates, for an asset whose own metadata claims exposure, for a pod, container or job dead by the sweep's view, for an asset first seen after the sweep's view, and for a resource no asset row names; a drawn exposure edge is still evidence. Five of these classes (unevaluated types, metadata claims, dead ephemeral assets, new assets and resources with no asset row) read "none" before, so their decisions re-reason once after the upgrade. A known asset collected again since the sweep's view also reads unknown until the next sweep, but that recurs after every collection, so it does not count as a change in a decision's context. During a correlation outage an exposure tier unknown only for that reason does not count as a change in a decision's context, as the stale blast walk does not, so the outage does not re-reason every edgeless resource; an exposure edge drawn or gone meanwhile does. This covers the workloads a supply-chain package's exposure is read from.
- A GitHub sync that ran out of its collection time budget recorded an error and wrote nothing, discarding the repositories it had already read; an installation whose sync takes about as long as its budget flapped between ok and error. It is now partial: it keeps the repositories read through every step, names the unread ones and where it stopped in the connector note (for example `collection stopped during the repository source scan: 12 of 840 repositories not read this sweep`), and claims no listing complete, so no unread repository, or anything it declares, is retired or resolved for its absence. Each sync now reads the repositories read least recently first, as AWS does with its regions, so successive syncs cover the whole installation.
- A deep link into Findings that named a filter but no view (a Home signal row, Drift's "N findings →", the Decisions and verdict-queue "findings →", Compliance) opened the Must-fix class tab, whose empty state hid the finding that was clicked. A link with a filter and no view now opens the All view, and every such link names `view=all`. A Home signal row opens its highest-scored finding (`top_finding_id`, new on `GET /api/findings/clusters` and MCP `list_finding_clusters`); "View all N instances", "View all findings", the runtime-alerts link and the below-threshold tile open All with their filter.
- The empty Must-fix class list said no finding was internet-reachable and exploitable with real blast radius, a claim of fact while reach and blast were unknown for many findings. It now says no finding is currently classed must-fix, counts the findings with no class and the elevated ones, and says that is not evidence of absence. `GET /api/findings/summary` and MCP `get_findings_summary` add `by_must_fix_class` (the `""` key is findings with no class).
- A grouped findings row showed its top instance's fix ("No fixed version identified for this package release") beside instances that named an upgrade. `GET /api/findings/clusters` now carries `remediation` only when every instance shares it, and `remediation_differs` when they do not; Home and the grouped Findings view then say "fixes differ per instance".
- A decision rationale could end in model residue: a stray closer ("…running it.}") or a zero-width space. Plan text cleaning now removes zero-width and invisible characters (zero-width space, word joiner, BOM, soft hyphen, and a zero-width joiner or non-joiner that joins nothing; one between letters or emoji, as in an emoji sequence or a Persian word, is kept) and a trailing `}` or `]` that closes nothing the text opened. It runs on fresh plans, cached plans when reused, recorded decisions and queue items on read, and now also the reasoning in `GET /api/findings/{id}` and MCP `get_finding_context`.
- An Observe decision, which only reads, carried the "Safe to fix" label. The safety pill on the verdict queue, the Decisions page, the proposed fix and the finding panel now reads "Read-only" for an Observe decision; the band still grades every state-changing one.
- The true-severity belief of a finding with no must-fix class read "critical, confirmed, high — score-derived true severity; no must-fix signal" while its deployment and exposure were unknown. Its claim now says reach and exposure are unknown, and without a page-level floor (KEV, active compromise) it is proposed at medium confidence instead of confirmed at high; with one, the claim says the severity is confirmed by that signal, not by reach. A floor's own clause (a high floor's reach-independent signal) stays in the claim. Beliefs take the new wording when they are next formed.
- The Identity "People with cloud access" card said "0 IAM principals across accounts" beside thousands of IAM roles. The line now says what it counts: IAM users with console sign-in, once per account, and that roles are not counted there.
- A failed connector sync always said "Check your credentials and try syncing again", including a cancelled storage read. The advice now follows the error: credentials and permissions only for a refused credential or missing permission, "interrupted, not refused" for a cancelled or timed-out read, and otherwise to sync again. An asset lookup failure no longer reads "ByIDs: ByIDs:".
- The Assets list badged an asset INTERNET when it had a public IP or a domain, so an S3 bucket showed the badge while its detail panel said not internet-exposed. List rows (`GET /api/assets`, both views) now carry `exposure_tier` as a claim, `confirmed` or `possible`, from the same fresh `exposed_to_internet` edges and rule as the single-asset read; the badge and the asset page header follow it, and an address is never a claim. The "Internet-facing only" filter selects the same claims: an exposure edge graded `none` no longer matches it, and an edge whose properties the asset read cannot decode still does, as the read counts it possibly exposed.
- Route 53 record names showed AWS's octal escapes (`\052.app.example.com` for `*.app.example.com`). The AWS collector now decodes `\NNN` escapes in record names, alias targets and record values, so the name, domain and values that people, matching and the takeover checks read are decoded. A record's id keeps the name as Route 53 returns it, so its findings and suppressions do not move; an escaped record's name changes once, on its next sync. The Assets list shows a DNS record's type (A, AAAA, CNAME…) beside its name, so two records of one name are told apart.
- Drift described every first sighting as a creation ("New IAM identity created", "New EC2 instance launched — verify it was intentionally provisioned"), though most were resources newly readable to the connector (a region, account or IAM read for the first time). A `new_asset` event now says the resource was created only when its own creation time, where the collector records one (`created_at`, `pod_created_at`), lies within a day before it was first seen. Otherwise it says first seen, that the resource may be new or newly readable, and keeps the type's review step. Drift events add `created_at` when known. Most AWS and GCP resource types record no creation time, so they read as first seen.
- The posture banner said "Evidence is stale for aws: controls that read it are not assessed until a connector syncs successfully" when one AWS account of nine kept finishing partial, while those controls showed failing. The rule stays: one stale connector makes its cloud stale, because checks are evaluated across the cloud and an unread account can hold a failing resource (ADR 093, amended). Each cloud in `GET /api/compliance`, `GET /api/compliance/frameworks/{id}` and MCP `get_compliance` now names the connectors behind it in `stale_connectors` (`reason`: `partial_streak`, `no_recent_success` or `never_synced`, with `partial_streak` and `last_success_at`), or a cloud-level `stale_reason` (`no_connector`, `no_inventory`). The banner names them and says what staleness does: a control that reads the cloud cannot pass; with no failing finding it is not assessed or partial, and one failing on a live finding stays failing.
- The finding risk story said its verdict twice for a type the graph does not walk ("The blast radius is unmeasured: the graph does not walk package (…); blast radius is unmeasured."). The unwalkable reason now carries only the why, and each caller states the verdict once: the risk story, the enrichment factor, `get_asset_context`, the alert context and the 422 from `GET /api/assets/{id}/blast-radius`, whose detail still begins "blast radius is unmeasured:".
- The graph quick-start query "Full supply chain chain" is now "Full supply chain attack path".
- An AWS sync could finish partial with only the generic note ("a collector skipped part of its collection without reporting why"). Every best-effort AWS skip now names what it did not read, where and why, for example `lambda not fully read (eu-west-1, us-east-1): throttled by AWS (ThrottlingException)` or `security group not fully read (eu-west-1): access denied (UnauthorizedOperation): the connector's role lacks the permission`. The note is one entry per read and error class, with the regions or zones it hit, capped at 20 entries. This covers each family skipped in a region or among the global services, a failed region listing (only the base region was swept), and partial sub-reads: EKS clusters and node groups, ECS clusters, services, running task images, task definitions, target groups and capacity providers, Route 53 record sets, S3 buckets and Multi-Region Access Points, RDS proxies, global clusters and event subscriptions, and Redshift Serverless namespaces. A sweep that CIEM made partial, because the organization's service control policies could not be read from the inventory store, now says so too. When the generic note is still stored, the worker logs a warning with the connector ID, so any remaining case can be found.
- Correlation failed every sweep once an AWS estate's IAM roles and users, with their identity policy documents, outgrew the 16 MiB context budget (`staged rule can_assume: complete context bytes`; `ec2_instance_profile` and `declared_identity_ownership` failed the same way). A failed sweep publishes nothing, so no correlated edge (`can_assume`, `has_role`, exposure and the rest) was re-stamped, assets added since the last success got none, and older edges would age out of every read 48 hours after it. A rule context now drops identity policy documents, which only `can_assume`, `iam_effective_permissions` and `secret_access` read, and those three read principals in bounded pages: `can_assume` keeps only each principal's `sts:AssumeRole` grant, charged to the context budget. The published edges are unchanged. A context refusal now names the measured size and the budget.
- The enrichment drift sweep (`enrich_sweep`) failed with `check enrichment inputs: context deadline exceeded` when a source page held thousands of findings: checking each one's graph signals and peers outlived the job's five-minute deadline, nothing the page had checked was kept, and the retry checked the same page again. A page now stops checking after 90 seconds (or 30 seconds before the job deadline), and the sweep cursor advances only past the findings it checked; the rest are read again on the next page. Peer inputs are read per 500 findings instead of for the whole page up front.
- An AWS account with thousands of IAM roles finished every sync Partial: global services ran past the 20-minute collection budget and the scopes behind them were never read. The IAM collector read roles one at a time, with three or more sequential calls each (attached policies, inline policy names, each inline document, `GetRole`). Roles, their trust, attached and inline policies, permission boundaries and the customer-managed policy documents now come from paginated `iam:GetAccountAuthorizationDetails` pages, which the connector role already needed. A role is described with `GetRole` only for a last-used date its listing row lacks, and Access Advisor still runs only for admin-ish roles. Those per-role reads, the AWS-managed policy documents and the per-user reads run six at a time with adaptive IAM retries. What is not read stays unknown, as before: a failed `GetRole` leaves `last_used_days` absent, an unreadable document or an inline policy listed without its document leaves `policies` off the role, and a failed listing page fails the IAM read. Global services may now hold at most half the collection budget. Past it they are cut and reported unread, and they are not stamped read, so they lead the next sweep while the regions get the other half. Each sweep logs `global services timing` (each service's duration, the slowest, whether the scope was cut) and `iam collection timing` / `iam roles read` (phases, `GetRole` and Access Advisor call counts, throttled retries) at info.
- An AWS account with thousands of IAM roles finished every sync Partial: global services ran past the 20-minute collection budget and the scopes behind them were never read. The IAM collector read roles one at a time, with three or more sequential calls each (attached policies, inline policy names, each inline document, `GetRole`). Roles, their trust, attached and inline policies, permission boundaries and the customer-managed policy documents now come from paginated `iam:GetAccountAuthorizationDetails` pages, which the connector role already needed. A role is described with `GetRole` only for a last-used date its listing row lacks, and Access Advisor still runs only for admin-ish roles. Those per-role reads, the AWS-managed policy documents and the per-user reads run six at a time with adaptive IAM retries. What is not read stays unknown, as before: a failed `GetRole` leaves `last_used_days` absent, an unreadable document or an inline policy listed without its document leaves `policies` off the role, and a failed listing page fails the IAM read. Global services may now hold at most half the collection budget when other scopes ran first, and all but a fifth of it when they lead the sweep, so the regions always advance. Past their share they are cut, reported unread and not stamped read, so they lead the next sweep with the larger share: global services that need up to four fifths of the budget are read in full at least every second sweep. The connector note names the cut, for example `global services used their share of the collection budget (10m0s of 20m0s); iam not fully read; they lead the next sweep`. Each sweep logs `global services timing` (each service's duration, the slowest, whether the scope was cut) and `iam collection timing` / `iam roles read` (phases, `GetRole` and Access Advisor call counts, throttled retries) at info.
- MCP `get_estate_overview` left an errored or pending connector out of every bucket, so `sync_ok`, `partial` and `stale` summed to less than `enabled` and a failing connector appeared nowhere. It now adds `pending` and `error`, every health of an enabled connector has one bucket, and the buckets sum to `enabled`; a test walks every connector health so a new one cannot be dropped. Home and the connectors page already counted every health.
- `graph_query` and `run_cypher` returned a relationship whose endpoint the query matched but did not return (the `'internet'` node of an `ExposedToInternet` rel) with an empty `dst_id`, as they did for an endpoint returned in a later row. Both endpoints are now named by asset id. Saved-query change detection still keys an endpoint the query did not return as before, so a scheduled detection does not re-fire on upgrade.
- Batch enrichment (`enrich_batch`) failed with `prepare: context deadline exceeded`, or with a KEV re-read timeout during scoring, when preparing a 128-finding unit (each finding's graph signals) outlived the job's five-minute deadline: nothing the unit had prepared was kept, and the retry prepared the same rows again. A unit now stops preparing after 60 seconds (or 90 seconds before the job deadline), scores and persists what it prepared, and acknowledges only those findings; the rest stay pending for the next slice. A job starts a further unit only with at least 150 seconds left.
- Estate overview changes carry `asset_id`, and for a field edit `field`, `old_value` and `new_value`, so two images pulled by one tag no longer read as one duplicated row. A container image whose tag reference moved is reported as `field: image_tag` and explained as a moved tag with unchanged content, not as a rename to confirm; the drift feed's `why` says the same.
- Must-fix read an unknown internet reach as "contained". Public-IP EC2 instances whose exposure tier read unknown (no recent exposure sweep) were classed `contained` ("no internet-reachable attack path"), with every CVE finding on them, because the graph reach walk called any node it did not reach unreachable. The walk now reads a node as unreachable only when the evidence stands behind it, the same evidence the asset exposure tier needs: a full exposure sweep completed within the edge freshness window (otherwise every node it did not reach is unknown, and `graph_ladybug_reach_complete` reads 0), and no exposure claim in the node's own metadata that no edge draws. The graph schema load revision moves, so the graph rebuilds once from ClickHouse.
- `get_finding_context` and `GET /api/findings/{id}` gave two answers for a package on a modeled internet path: must-fix `elevated` with `exposure.internet_reachable` true, beside `repository_lineage.exposure_known` false and a narrative calling the workload's exposure unknown, because the lineage read only direct exposure edges and an unread SBOM made it unknown. A package whose must-fix verdict rests on a modeled path now has `repository_lineage.exposure_tier` and `exposure.edge_tier` `reachable` with `exposure_known` true, and the narrative and the decide prompt say the workload has a modeled internet path.
- A known-exploited (KEV) package whose deployment no lineage resolved had a blank must-fix class, which left it out of every must-fix view. It is now `elevated`, and its reason says where it runs is unknown; it is never `must_fix` without evidence.
- An observed active compromise (a threat detection in the page band, such as GuardDuty `InstanceCredentialExfiltration` or `ResourceCredentialExfiltration`, crypto mining or malware) was at most `elevated`, because `must_fix` needed an internet path and a blast radius of 5+, which a stolen credential's identity never has. It is now `must_fix` on the threat itself, and its reason says so. Credential exfiltration stays `must_fix` after its resource is gone; mining or malware on a host not seen for over 7 days is `elevated`, its reason saying the host is gone. ADR 044 records these decisions.
- The decide prompt and the finding context named the privesc peer flag `privileged`, which a rationale read as "the role is not privileged". It is `privesc_peer_finding` (a ciem_privesc finding on this resource; false is not "unprivileged") in the prompt, the adjudicator prompt and `GET /api/findings/{id}` / MCP `get_finding_context` (`exposure.privesc_peer_finding` replaces `exposure.privileged`; the decision webhook keeps `privileged`).
- The reasoning-cache logic version is now v2, so cached rationales reasoned over a blast radius of "0, known" re-reason on their next decision (one LLM call per cached plan, one at a time behind the respond queue guard). The enrichment logic version is now v15, so findings whose must-fix class moves re-enrich once.
- CIEM and must-fix false positives:
  - Privilege-escalation findings on AWS service-linked roles only their service can assume (SSO, StackSets org member, AutoScaling, EKS node group) stayed open after the engine stopped raising them, because a large account's sweeps are partial and resolution was withheld. They now resolve, also on a partial sweep, once the role itself was read.
  - `aws-iam-role-cross-account-no-external-id` no longer fires on a trusted service-linked role or the role's own AWS Organization management account (AWS's StackSets pattern). When organization membership was not read, the finding stays and its metadata says so.
  - `aws-iam-public-trust-policy` no longer fires on Google federation pinned to one service account by a literal `accounts.google.com:aud`.
  - An sts:AssumeRole or trust-policy-rewrite path (aws-privesc-15, -16) carries an escalation verdict in finding metadata (`escalation`: `proven` or `unknown`). It is proven when a role it can reach is known to be admin and, for AssumeRole, that role's trust admits the principal without a Condition; another connector's admin grade counts too. An unknown path is weighed as before but held at must-fix `elevated`, never `must_fix`. Findings written before the verdict existed keep their earlier treatment.
  - The blast-radius walk follows `can_assume` and `can_escalate_to` only from the principal to the role it reaches, and no longer counts policy documents as reachable assets.
  - A deterministic must-fix or elevated belief resting on a modeled internet path is `proposed` at medium confidence, not `confirmed` at high.
  - A principal whose policies were read but whose SCP coverage was not has privilege tier source `organization_policy_unread`, not `no_permission_data`.
  - The CIEM logic version is now v3 and the enrichment logic version v12, so every connector backfills its CIEM findings on its next sync and findings re-enrich once.
- A blast radius of 0 was reported as measured for assets the graph cannot walk out of. A KEV package finding scored 97 read "the blast radius is 0 reachable assets" in its decision. Every blast-radius reader (the decision, `GET /api/findings/{id}`, MCP `get_finding_context`, `get_alert_context`, `get_asset_context` and `investigate_resource`, and the score's blast factor) now reports such an asset as unmeasured with the reason (`blast.unmeasured_reason`, `blast_radius_reason`). This covers a package, a subnet, a cloud account, an IAM policy, a DNS zone, an Elastic IP, a bucket, a secret, a database, a Kubernetes role or workload controller, a container image, an Azure identity, and any asset whose walk reaches only sentinels. For a package the reason points at `repository_lineage`. The blast factor adds nothing and says "unmeasured" instead of "0 reachable assets", and must-fix reads the blast axis as unknown.
- Blast-radius counts differed between tools for the same asset. Every view now walks the same edges, the attacker steps the graph engine loads: ownership, IaC declaration, network containment, peering, attached policies and pod containers are not followed. Every view also walks to the seed's own depth: 2 hops, or 3 for a Kubernetes pod or workload, whose pods reach their role through a service account. Responses name the depth (`max_depth`, `blast_radius_depth`). Sentinel nodes (the internet, the `secret:*` wildcard, data classes) are never counted; `GET /api/assets/{id}/blast-radius` returns them in a separate `sentinels` field, and `direction=attack` on a type the graph does not walk out of is a 422 that says why.
- Reachable-asset lists ranked by, and showed as `risk_score`, the stored graph base score. MCP `get_asset_context` `reachable`, `investigate_resource`, the finding page's blast list and graph, and `get_alert_context` `top_reachable` now rank by each asset's worst open finding score (`max_score`). Each says whether it was read (`reachable_risk_known`, `blast.risk_known`, `blast_radius.risk_known`), and shows "risk unknown" when it was not.
- The default `get_compliance` and the Posture page showed controls passing while their cloud's evidence was stale or partial. The default coverage now applies the same cloud-evidence gate as the framework view (a control whose only cloud is stale reads `not_assessed`), and returns `clouds` and each control's `stale_clouds`. Google Workspace and Okta inventory are judged by their own connectors.
- Compliance failed cloud controls on IaC findings alone. In an estate with only AWS and GitHub connectors, `get_compliance` reported CIS-GCP-4.1, CIS-GCP-6.2, CIS-AZ-6.5, CIS-K8S-5.1 and CIS-K8S-5.1.1 as `failing` with no stale cloud, on Terraform and Helm in repositories, sample code in a fork included; the framework view (NIST SP 800-53) failed requirements the same way, because an open finding also brought a cloud with no connector into scope. Only live evidence now fails a control or requirement. An IaC finding is listed apart as `declared_checks` ("declared in code; no live evidence") on each control and requirement, and in a new last CSV column, `declared_in_code_checks`; it never brings a cloud into scope, so a control for a cloud with no connector or inventory stays out of scope. On a connected cloud the live check decides the state, and the declaration is shown beside it. The auditor export's `failing_resources` no longer counts the repository that declares a resource. The Posture page and the framework requirements label these "declared in code" and count them apart from failing.
- A cloud's `has_inventory` and `stale` differed between `get_compliance` and its `framework` form: GitHub with 1043 repositories read `has_inventory: true` in one and `has_inventory: false, stale: true` in the other, because inventory was read only for the asset types each view's checks grade. Both views now read one definition, the providers with live inventory on the Assets page (IaC `declared_*` rows excluded).
- MCP `get_compliance` with `framework` was cut at the response cap (43 of NIST's 222 requirements) with a hint to narrow with `list_frameworks`, which switches mode and reaches none of the rest. The framework form now pages: `limit` (1-500) and `cursor` (`next_cursor` of the previous page, bound to its framework), with the whole framework's counts on every page, and an over-cap response names the `limit` to page with.
- An asset's `risk_score` was its graph base score (80 for an open critical finding, 60 for high, otherwise 0), so an internet-facing instance with a scored medium finding read "risk score 0". The asset API serves it as `graph_base_score`, adds `risk_known`, and the Assets page, asset detail and investigate summary show the finding rollup (`max_score`) as the asset's risk.
- A package's install locations read "0 running" while container runtimes had no workload inventory. `running_known` is now false then, with `running_gap` saying why; an account-limited caller is judged by its own accounts' inventory sources and runtimes. The finding page never says "Isolated" when the blast radius is unmeasured or the resource has dependents or installs, shows the "no assumable high-risk roles" chip only where that query can answer, and labels the score factors with when they were recorded (`factors_as_of`).
- The enrichment logic version is now v14, so findings whose blast factor changed re-enrich once.
- An AWS region whose endpoints the collector's network cannot connect to (an egress firewall that drops the traffic, no route, a resolver that does not know the name, an HTTPS proxy that cannot reach them) held a large account's sync for most of its 20 minute collection budget: each of the region's calls spent up to three 30 s dial timeouts, and one such region took 952 s of the 1200 s budget. The collector now probes two of a region's endpoints at once before its calls, each bounded at 25 s: EC2 (`DescribeRegions` for the region) and Lambda (`GetAccountSettings`). A probe fails when it cannot connect: DNS lookup failed, connection refused, no route to host, connection or TLS handshake timed out, a proxy that is unreachable, answers CONNECT with 502, 503 or 504, or does not answer CONNECT within the 10 s connect timeout, or no answer within the bound. If both fail, none of the region's calls run (about 25 s at most). If only EC2 fails, every call to the EC2 endpoint is skipped, the EC2 services in the regional catalogue included, and the rest run, since egress filtered by hostname or PrivateLink without an EC2 endpoint can leave them reachable; each of their calls that cannot connect stops after two attempts. If only Lambda fails, nothing is skipped on that account. A region with anything skipped is unread (so, for one, a complete GuardDuty listing elsewhere does not close the account's listing-unread finding), is not stamped read, nothing skipped counts as complete, it is never reported as a region denied to the connector, and the connector's note says, for example, `1 region not fully read, unreachable from the collector's network: me-south-1 (EC2 endpoint: connection timed out; Lambda endpoint: connection timed out; nothing in it read); check the collector's egress (firewall, proxy, routes, DNS), not the connector's permissions`, apart from the regions a budget cut left unread. Any answer from AWS, a refusal included, counts as reachable. It does not count as leading the sweep, so a region too big for the budget behind it is still stamped read when the deadline cuts it. If the probe fails because STS cannot be reached for credentials, that is no region's fault: the sweep stops there, its remaining scopes are unread, and the note says once that the STS endpoint is unreachable. A role connector's credentials are fetched first, before the account check, and again before each region's probes (free once cached), within 150 s in all: longer than one attempt's read window plus a retry, or a hub-to-member role chain. Only no answer within that bound, or a failure to connect that the next fetch repeats (so not one DNS blip), stops the sweep, with an error naming STS, or naming the base credentials (instance or task role) when it is their endpoint that does not answer. A silent STS costs at most 150 s instead of every call waiting it out in turn, an account check that STS leaves unanswered names STS too, and a refusal from STS is not read as the network's. Behind an `https://` proxy the CONNECT travels inside TLS, so only the probe's 25 s bound applies to a proxy holding it. A GuardDuty listing that could not connect says so in the account's listing-unread finding, whose remediation then names the egress rather than permissions. The collector's connect and TLS handshake timeouts are now 10 s (were 30 s and 10 s), and a call whose attempts fail to connect stops after two attempts; throttles, 5xx responses and resets keep the SDK's three.
- A Debian or Ubuntu package finding wore NVD's severity even when the distribution rates the CVE as a non-issue. For example, CVE-2019-1010022 on glibc is "unimportant" in Debian but scores 9.8 in NVD, so the libc6 finding was critical and must-fix `elevated`. A distro package's severity now comes from the distribution's own rating when the advisory carries one: Debian's per-package urgency, or Ubuntu's priority. "unimportant" and "negligible" cap the severity at low. The finding's metadata adds `distro_severity` and `cvss_severity`, which keeps NVD's view visible. A CVE whose description is marked DISPUTED gets `disputed: "true"`. A DISPUTED CVE, or one rated unimportant or negligible, is never must-fix elevated on exposure unless it is known-exploited (KEV), and its exposure no longer floors it to the pipeline band.
- GuardDuty `UnauthorizedAccess:IAMUser/ResourceCredentialExfiltration.OutsideAWS` (a credential of an ECS task, Lambda or EKS pod used outside AWS) only reached the actionable band, and must-fix classed it `routine`, shown as "Not urgent". It now pages, like `InstanceCredentialExfiltration`. A behavioral threat detection is never must-fix `routine`: it is `elevated` when its family or severity earns a threat floor, and has no class (shown as "Urgency ?") when it does not.
- A language package (npm, PyPI, Go, Maven and the other language registries) took a CVE its advisory lists in OSV's `upstream` field as its check id, and with it that CVE's KEV and EPSS. That CVE belongs to a different implementation. Such a CVE is now context: it appears in the description and in `related_upstream_cves` metadata. Distribution packages, and any ecosystem not known to be a language registry, keep the upstream CVE as their identity. Finding ids change for these findings: a language-package finding keyed on an upstream-only CVE is resolved as fixed at the next OSV refresh, and reopens under the advisory's own id. A CVE an advisory lists in `aliases` is unchanged. This does not cover GO-2026-6888 (andybalholm/brotli), which aliases CVE-2026-111497.
- `aws-alb-internet-facing` fires on Network and Classic load balancers too, but was titled "Application Load Balancer is internet-facing". Its title and text are now type-neutral ("Load balancer is internet-facing"). The check id is unchanged.
- The enrichment logic version is now v10, so threat and supply-chain findings re-enrich once after the upgrade.
- AWS cost collection never worked on a deployment whose connector roles trust only the worker: it ran in `serve`, whose task identity those roles do not trust, so every connector failed `sts:AssumeRole` and the Cost page showed `credential_error` for each one. Collection is now a River job (`cost_collect`) in the worker, the identity that already assumes each connector's `role_arn` for the sync. It runs on worker startup and every 6 hours, one copy at a time, skips a connector collected in the last 5 hours, and `COST_COLLECT_DISABLED` now applies to the worker. Each attempt's outcome is stored in Postgres (new table `cost_collect_status`, migration 00041), so `serve` reports the worker's outcomes after any restart.
- AWS cost collection never worked on a deployment whose connector roles trust only the worker: it ran in `serve`, whose task identity those roles do not trust, so every connector failed `sts:AssumeRole` and the Cost page showed `credential_error` for each one. Collection is now a River job (`cost_collect`) in the worker, the identity that already assumes each connector's `role_arn` for the sync. It runs on its own `cost` lane about 30 minutes after the worker starts and then every 6 hours, one copy at a time. It skips a connector whose last billed attempt or newest snapshot is under 5 hours old, takes the least recently attempted connectors first, and when its 50 minute budget runs out records the rest as `not_attempted` rather than as a config error. Each attempt's outcome is stored in Postgres (new tables `cost_collect_status`, removed with its connector, and `cost_collect_run`, migration 00041) even when the attempt timed out, so `serve` reports the worker's outcomes after any restart. `COST_COLLECT_DISABLED` now applies to the worker, and `GET /api/cost/status` reports it as `collection_state`. Disabled and deleted connectors are no longer listed.
- AWS cost collection never worked on a deployment whose connector roles trust only the worker: it ran in `serve`, whose task identity those roles do not trust, so every connector failed `sts:AssumeRole` and the Cost page showed `credential_error` for each one. Collection is now a River job (`cost_collect`) in the worker, the identity that already assumes each connector's `role_arn` for the sync. It runs on its own `cost` lane about 30 minutes after the worker starts and then every 6 hours, one copy at a time. It skips a connector whose last billed attempt or newest snapshot is under 5 hours old, takes the least recently attempted connectors first, and when its 50 minute budget runs out records the rest as `not_attempted` rather than as a config error. A run cancelled by a deploy stops there and leaves the remaining connectors' status as it was; a cancelled read is never recorded as a config error or a failed call. Each attempt's outcome is stored in Postgres (new tables `cost_collect_status`, removed with its connector, and `cost_collect_run`, migration 00041) even when the attempt timed out, so `serve` reports the worker's outcomes after any restart. `COST_COLLECT_DISABLED` now applies to the worker, and `GET /api/cost/status` reports it as `collection_state`. Disabled and deleted connectors are no longer listed.
- `GET /api/cost/status` and the MCP `get_cost_summary` put the connector's UUID in `account_id` when the connector named no account. The account now comes from `account_id`, else the account in `role_arn`, else it is unknown: `account_id` is omitted and the new `account_known` is false. `detail` is now a fixed sentence per outcome. The raw AWS error, which names role ARNs, account ids and authorization ids, stays in the worker log.
- The Cost page blamed a missing IAM permission for every collection failure. Its headline now names the cause the attempts recorded (a credential failure points at the role trust), links the Cost Explorer setup guide, and the "Billing data collected" card is styled as a warning when nothing was collected. A failing connector is listed even when others have billing data, and switched-off collection is named as such.
- The identity census reported "0 people with cloud access" as measured beside 40 Identity Center landing roles, because only IAM users counted as people. The people count (`humans.distinct_known`) is now unknown whenever people sign in through SSO (AWSReservedSSO_* roles, Identity Center permission sets or groups) or a SAML provider and the directory behind that door is not collected: Identity Center's users for SSO, the SAML provider's own directory for a role trusting it. `distinct` is then a lower bound. The census adds `federation.saml_federation_roles`. A role trusting SAML in any statement of its trust policy now counts as SAML, not only when SAML comes first. The Identity graph no longer counts repositories' OIDC trusts as human edges.
- The identity census reported "0 people with cloud access" as measured beside 40 Identity Center landing roles, because only IAM users counted as people. The people count (`humans.distinct_known`) is now unknown whenever people sign in through SSO (AWSReservedSSO_* roles, Identity Center permission sets or groups) or a SAML provider and the directory behind that door is not collected: Identity Center's users for SSO, and for a role trusting a SAML provider the collected directory the new `IDENTITY_SAML_DIRECTORIES` setting maps that exact provider to (a provider's name is free text and proves nothing, so an unmapped provider leaves the count unknown). `distinct` is then a lower bound. The census adds `federation.saml_federation_roles`. A role trusting SAML in any statement of its trust policy now counts as SAML, not only when SAML comes first. The Identity graph no longer counts repositories' OIDC trusts as human edges.
- The identity census reported "0 people with cloud access" as measured beside 40 Identity Center landing roles, because only IAM users counted as people. The people count (`humans.distinct_known`) is now unknown whenever people sign in through SSO (AWSReservedSSO_* roles, Identity Center permission sets or groups) or a SAML provider and the directory behind that door is not collected: Identity Center's users for SSO, and for a role trusting a SAML provider the collected directory the new `IDENTITY_SAML_DIRECTORIES` setting maps that exact provider to (a provider's name is free text and proves nothing, so an unmapped provider leaves the count unknown). `distinct` is then a lower bound. The census adds `federation.saml_federation_roles`. A role trusting SAML in any statement of its trust policy now counts as SAML for the census, not only when SAML comes first.
- The identity census reported "0 people with cloud access" as measured beside 40 Identity Center landing roles, because only IAM users counted as people. The people count (`humans.distinct_known`) is now unknown whenever people sign in through SSO (AWSReservedSSO_* roles, Identity Center permission sets or groups) or a SAML provider and the directory behind that door is not collected: Identity Center's users for SSO, and for a role trusting a SAML provider the collected directory the new `IDENTITY_SAML_DIRECTORIES` setting maps that exact provider to (a provider's name is free text and proves nothing, so an unmapped provider leaves the count unknown; a role trusting several SAML providers needs every one mapped, and the collector now records them all as `federated_saml_providers`). `distinct` is then a lower bound. The census adds `federation.saml_federation_roles`. A role trusting SAML in any statement of its trust policy now counts as SAML for the census, not only when SAML comes first.
- A privilege-escalation finding on an IAM role was demoted as SSO-gated when its trust policy named SAML (first) and the role's name started with `AWSReservedSSO_`, even when a GitHub pipeline could also assume it through an OIDC statement, or the role was customer-made outside Identity Center's path. The demotion now needs a trust that admits SAML alone (no OIDC or unrecognised federated principal, no AWS or service principal, nothing public; the collector records it as `federated_saml_only`) on a role under `/aws-reserved/sso.amazonaws.com/`. The enrichment logic version is now v11, so findings re-enrich once; until a role's next IAM sync records `federated_saml_only`, its privesc findings are not demoted. The Identity graph no longer counts repositories' OIDC trusts as human edges.
- A partial sync whose collector gave no reason left an empty note beside `partially_stale`; it now records that the sync finished partial. The time-budget note names every unread scope (up to 100, then says how many more) instead of five and "...", and the connector card expands a long note.
- The enrichment logic version is now v13: routine findings rewrite their must-fix reason once, and findings on public repositories re-score now that a public repository no longer counts as exposure. Where the band does not move, the pass skips decide and alert.
- MCP `investigate_resource` served the domain asset, blast-radius assets and edges with Go field names (`AccountID`, `Metadata`) and the asset's raw metadata, including `userdata_secrets`. Its `asset` is now the `get_asset_context` block (with `risk_known`), reachable assets and edges are snake_case rows, and no asset response (REST, MCP or chat) serves the credential metadata keys (`userdata_secrets`, `plaintext_secret_env`, `metadata_secrets`, `config_secrets`, `disk_secrets`). MCP `suppress_finding` now returns the `GET /api/suppressions` row instead of the untagged domain struct. The chat agent's `get_asset` and `get_finding_context` serve the REST response shapes too, and the asset change history (`GET /api/assets/{id}/changes`, kept 7 years) no longer records or serves the credential keys.
- MCP `graph_query` answered "which EC2 instances are directly exposed to the internet?" with every EC2 instance: the traversal spec cannot filter by a property and returned every seed. The spec translator now sends property questions to the Cypher path, and every answer carries `translation_path`, the `spec` or `cypher` that ran, `spec_skipped`, and `warnings` when the query does not apply an exposure, KEV or encryption filter the question states, judged by the graph's own property and rel names matched as whole identifiers.
- MCP `live_aws_describe` and `get_cloudtrail_events` answered a missing `connector_id`, `resource` or `resource_id`, and an unknown `action`, as a failed tool call. They are now invalid params, before any audit row or worker call.
- MCP `list_drift_events` called the number of events it returned `total`. It is now `returned`, with `count_at_least` when the limit cut the read.
- `get_disk_scan_status` and `GET /api/assets/{id}/disk-scan` reported state `none` with no reason for a VM whose connector has disk scanning off. The state is read against the connector's current mode (`not_enabled`), an enabled connector's unstamped VM is `none` with gap `not_recorded`, and every unread state carries a `reason`; a VM whose connector was deleted says so (`connector_removed`).
- The routine must-fix reason said "not exploitable" for findings where no exploitability evidence was found. It now reads "no exploitability evidence (no KEV, no privilege-escalation path)"; enrichment `LogicVersion` v13 rewrites the stored text once (no decide or alert).
- 9,823 package rows kept the provider `kubernetes` legacy image scans stamped on them, so `get_asset_summary.by_provider` counted them as Kubernetes. ClickHouse migration 13 clears it.
- A GitHub repository whose alerts the App could not read looked clean beside "Secret scanning: enabled". Each repo asset now carries `code_scanning_alerts` and `secret_scanning_alerts` (`read`, `not_enabled` or `unknown`, with a reason), shown on the asset page. The org listing and the per-repository fallback agree, and a rate-limited sweep keeps the stored coverage for at most 72 hours after the day of the last read (`*_alerts_read_at`), then reports it unknown.
- A public repository's visibility counted as public access: an IaC finding in a public repo showed "public access observed" and `exposure.internet_facing: true`. It is now `exposure.public_repository`, source disclosure, never internet-facing, and the reasoner sees it as its own observation. Enrichment no longer counts a public repository as exposure (no age-decay exemption, no toxic combination); `LogicVersion` v13 re-scores those findings.
- Container images in ECR read `in_registry: false` with no `pushed_at` in `GET /api/assets/{id}/locations` and MCP `get_asset_context`, because an ECS task's or a Kubernetes pod's row for the same digest replaced the ECR listing's row whole. One sweep's rows for a digest are now merged in a fixed order, and a write keeps the registry facts a writer does not know (`in_registry`, `pushed_at`) from the stored row, with `in_registry_as_of` saying when the listing saw the image. A listing vouches for 72 hours; an older or never-listed image reads `in_registry_known: false` (new field), never "not in a registry". If the stored facts cannot be read, the row is written without them (logged), so it reads unknown and the sweep is not lost. The asset page no longer shows the raw `in_registry` key for an image, since it cannot show its age.
- A running workload's `cluster` in the locations read was its region. It is now the ECS or Kubernetes cluster, and absent for anything else.
- Packages found in container images read provider `kubernetes` and the `image_ref` of whichever image was scanned last. An image-scanned package now names no provider and no image: a write keeps the provider a package source wrote (`github` for the SBOM, `aws`, `gcp` or `azure` for a VM inventory) for 72 hours after that source last wrote it (`provider_as_of`), and the locations read lists every image that ships the package.
- Enrichment lost finding beliefs under load and never wrote them again: the worker logged `enrich: form belief failed` with `context deadline exceeded` and network timeouts hundreds of times an hour. Each finding's belief was written on its own, one after another at the end of the enrich batch, under the batch's read deadline, so the belief writes were the first to time out waiting for a ClickHouse slot. The failure was only logged, and nothing re-formed the belief of a finding that was unchanged and recently scored. An enrich batch now writes all its beliefs in one insert, which has its own 5 minute write budget like the batch's other enrichment writes. A failed belief write now fails the enrichment like a failed score write: the job retries, and the finding stays marked unfinished, so its next enrichment re-forms the belief even when nothing about the finding changed. A controlled must-fix verdict recorded without a control detail now still forms a valid belief, so no single finding can fail its whole batch on every retry.
- Decisions were made over the finding as it was when the decide job was queued. A queued decide is unique per finding, so a fresher enqueue was dropped and the old snapshot won, and a later enrichment that lowered the score never withdrew it: most recent decisions were for findings now scoring below 50, and the review queue filled with `monitor`-band clusters. The decide worker now reads the finding again when the job runs and decides over that row. It cancels the job, with a log line naming the reason, when the finding is now below the pipeline threshold (50), resolved, suppressed or gone. A failed read of the finding or of its suppression is an error and the job is retried; it never falls back to the queued copy.
- The reasoning cache replayed plans from before the placeholder check for up to seven days, so plans whose summary was `x` or `placeholder` stayed on the record, and one summary ended in a leaked model control token (`<|end|>`). A cached plan is now checked like a fresh one before it is reused: an empty, placeholder or control-token summary or rationale is deleted from the cache and the finding is reasoned again. In a fresh plan, a chat-template control token (`<|end|>`, `<|eot_id|>`, `<|im_end|>` and the like) and anything after it is cut off, and the plan is rejected, and retried once, if what remains says nothing.
- Decisions were made over the finding as it was when the decide job was queued. A queued decide is unique per finding, so a fresher enqueue was dropped and the old snapshot won, and a later enrichment that lowered the score never withdrew it: most recent decisions were for findings now scoring below 50, and the review queue filled with `monitor`-band clusters. The decide worker now reads the finding again when the job runs and decides over that row. It cancels the job, with a log line naming the reason, when the finding is now below the pipeline threshold (50), resolved, suppressed or gone. A failed read of the finding or of its suppression is an error and the job is retried; it never falls back to the queued copy. The read asks for sequential consistency, so on replicated ClickHouse it sees the enrichment that queued the job instead of a replica's older score, which would have cancelled the decision for good.
- The reasoning cache replayed plans from before the placeholder check for up to seven days, so plans whose summary was `x` or `placeholder` stayed on the record, and one summary ended in a leaked model control token (`<|end|>`). A cached plan is now checked like a fresh one before it is reused: an empty, placeholder or control-token summary or rationale is deleted from the cache and the finding is reasoned again. In a fresh plan, a chat-template control token (`<|end|>`, `<|eot_id|>`, `<|im_end|>` and the like) and anything after it is cut off, along with the JSON closers (`"}`) just before it but not a quote or bracket that belongs to the text, and the plan is rejected, and retried once, if what remains says nothing.
- Finding context reported EPSS as 0 on every finding, even when the score factors quoted a 100% exploit probability, because only the worker had the EPSS catalog. `serve` now keeps its own catalog from the same feed (`INTEL_EPSS_DISABLED` turns it off), refreshed daily and retried hourly after a failed download. The CVE block carries `EPSSKnown`: a catalog that has not loaded yet, a CVE it does not hold, or a feed that is off reads as unknown, never as a 0% probability.
- Finding context did not say when its reads failed. `GET /api/findings/{id}` and the MCP `get_finding_context` now carry `factors_known` and `reasoning_known`, set from the actual read: a failed score-factor or reasoning read (logged) is unknown with no data, not "no breakdown" or "never reasoned". Findings never reasoned remain a known answer. The finding page says when the score breakdown is unavailable.
- MCP `get_finding_context` returned invalid JSON for a virtual machine with thousands of packages, because the 100 KiB result cap cut the blast-radius graph mid-string. The graph lists in the finding context are now bounded by structure: the seed and the 100 highest-risk assets, and up to 100 edges between them (privilege escalation edges first). `graph_assets_total`, `graph_edges_total` and `graph_edge_counts` (by edge type) cover the whole walk, with `graph_assets_truncated` and `graph_edges_truncated` flags, on REST and MCP alike.
- A worker with plenty of free memory still stopped all new enrichment, decisions and syncs while a graph rebuild, correlation or feed refresh was waiting or running, so the graph could stay empty or stale for tens of minutes, long syncs ran into their deadline, and the capacity status read `throttled` at 7% memory use. A heavy phase now starts beside light work whenever fresh memory readings show headroom for its reservation (the largest of its default, the most it has measurably added so far, and for the graph the size of the served graph; `GRAPH_MEMORY_MB` is the floor) plus an allowance for light work, and light work keeps running beside it while headroom lasts. Without that headroom, or without a fresh memory reading, the worker still drains and runs the heavy phase alone. At most one heavy phase runs at a time. A graph build that started beside light work and then finds its replacement does not fit waits up to five minutes for that work to finish, and goes back to the queue without spending a retry if it has not, and the next admission of the graph then drains at admission instead of starting beside the same work again; under memory pressure the light work is cancelled first and the build spared for one sample.
- The `deferred` capacity counter and `graph_worker_admission_deferred_total` grew by dozens per second because every wake-up of a job waiting in process counted as a deferral. They now count only admissions returned to the queue. The capacity status reads `throttled` only when memory or CPU is limiting work; a plain wait for earlier work is reported as `ready` with a reason saying so.
- A worker held at start-up because the migrate job had not run (an upgrade whose release adds a migration) looked healthy: it logged `waiting for migrations` at info every 30 seconds while serve answered `unknown`, `/api/graph/stats` a bare 503 and the MCP graph tools `tool execution failed`. The worker now serves its graph RPC status routes and `/metrics` before it waits, so `GET /api/graph/status` returns the new state `waiting_for_migrations` with `pending_migrations` (for example `clickhouse 34<35`, and no `node_count` or `last_built_at`, since nothing was built), `/api/graph/stats`, the Cypher, query, NL and expand routes and the named-query health probe answer 503 with `graph unavailable: worker is waiting for database migrations; run the migrate job`, and MCP `get_graph_stats`, `run_cypher` and `graph_query` return that same text. Where the query and status services differ (`GRAPH_RPC_URL` and `GRAPH_HEALTH_URL`, as in the Helm chart, whose query service lists ready pods only), a query that cannot reach the worker reads its status and reports the wait instead of a connection error. The Home and Explore notices name the operator action. The worker logs at warn once the wait passes 5 minutes, exports `graph_worker_waiting_for_migrations`, and the new `GraphWorkerWaitingForMigrations` alert fires after 10 minutes. The worker still reports not ready while it waits, and it starts by itself once the migrations are applied. See [Upgrades](docs/production-checklist.md#11-upgrades).
- `investigate_resource` on a container image that holds known-exploited packages said "risk score 0/100 — 0 findings (0 critical, 0 KEV)", and the asset page and `get_asset_context` counted none of them, because findings are keyed to the shared package asset and an image's own findings never include them. A container image or virtual machine now rolls up the open findings on the packages it runs (fresh `runs_package` edges): `GET /api/assets/{id}/package-findings` returns the total, counts by severity, the known-exploited count, the highest score and band, and the top findings (package, version, fixed version, severity, known-exploited; `top`, default 5, at most 20). MCP `get_asset_context` returns it as `package_findings` with a `known` flag, and `investigate_resource` carries the same block and says "N findings on its packages (K KEV)" instead of "0 findings". The image and host asset pages show a "Findings on its packages" card. The counts are lower bounds, and a total of 0 is unknown rather than clean, when the package list was cut at 2000 (`packages_truncated`), a VM has no recorded package inventory (`inventory_unknown`), a VM's OS has no advisory feed that matches its packages (`cve_not_matchable`), or an image has an open coverage finding (`imagevuln-os-packages-unmatchable` or `imagevuln-language-packages-incomplete`: `coverage_gap`); `count_at_least` and `lower_bound_reasons` say so. A failed read is a 503 (or `known: false`), never a zero. Counts include suppressed findings; the top rows carry `is_suppressed`, `exception_expired` and `suppression_known`. Package findings are shared across accounts, so an account-limited credential is counted only the findings reached through an image or host in its accounts.
- A package finding's context reported its workloads as none and its workload read as `complete` when no repository depended on it, and its exposure from an `exposed_to_internet` edge on the package itself, which can never exist. The context now follows package, container image and workload (and host inventories) the way the score does, lists the workloads running it, rolls exposure up as the strongest tier among them, and reports workload read, exposure and deploy state as unknown when the lineage was not read or the deploy state is unknown. The narrative says so instead of "no confirmation of direct public access".
- A known-exploited package whose only holders were registry-only images paged (scores 81 to 87). Deploy state now decides the KEV floor, as above.
- Decisions (`decide` jobs) waited behind enrichment for admission: they shared the enrichment class's slots, which every unclassified job kind also uses (two per CPU), and were charged the full 64 MiB light allowance although a decision mostly waits on the model. A decision now has its own admission class with its own slot count and a 16 MiB allowance, so it runs beside a heavy phase in headroom too small for other light work. It is still admitted only on fresh memory readings and still waits for a heavy phase that is draining.
- Every decision on a new install read as `insufficient` → escalated with nothing to say why, so hundreds of escalations looked like alarms about the plans. The outcome ledger starts empty and learns only from governor denials and fixes the executor ran, so an action class and resource type with neither (an IAM role, which has no executor action) stays at `insufficient` by design. Decisions (`GET /api/decisions`, MCP `list_decisions`) now carry `confidence_reason`: `cold_start` (no outcome history yet), `thin_history` (some outcomes, too few), `measured`, or `unknown` when the record does not carry its sample count. The summary (`GET /api/decisions/summary`, MCP `get_decisions_summary`) adds `confidence_reasons` and `cold_start_escalations`, and review queue items (`GET /api/queue`, MCP `get_review_queue`) carry `confidence_reason` from the current ledger (`unknown` when the lookup failed). The band itself and the routing are unchanged. The Decisions page, its detail panel, the queue cards and the finding's reasoning trace label a cold start as "cold start (no outcome history yet)". A denial is recorded as a failure and only a fix the executor ran as a success, so denials alone move the band to `low` at most. There is still no way for a person to confirm a fix made outside the executor, so for resource types with no executor action confidence cannot rise above `low`; recording a confirmed out-of-band fix is a follow-up (see [Architecture](docs/architecture.md#4-learn-confidence-from-human-verdicts)).
- `get_llm_usage` and `GET /api/llm/usage` reported `default_price_used_for_models: []` for spend that had been charged at the $15/$75 fallback price before `LLM_PRICES` named the model, because the list was worked out from today's price table. Each call now stores whether it was charged at the fallback (Postgres migration 39 adds `llm_usage.default_priced`; a call that cost nothing, such as one that failed before any tokens, is not counted as charged at it), and `default_price_used_for_models` and the new `default_priced_usd` come from that. Calls recorded before this release did not store it: they are counted in `price_source_unknown_calls`, `price_source_unknown_usd` and `price_source_unknown_for_models`, `price_source_known` is false, and `price_source_note` says the price source is unknown for those earlier calls, instead of an empty list reading as "none". The models the current table leaves at the fallback are listed in `unpriced_models`, and each usage line has `default_priced_calls` and `price_source_unknown_calls`. The Settings > LLM Usage page shows the same.
- A large GitHub installation never ingested an SBOM: `sbom_coverage` was `unknown` on every repository and no package asset existed. The SBOM read ran last in the sweep, over every repository in one pass, after every other collector had drawn on the installation's 5,000 requests per hour. Once the budget fell below the proactive-throttle floor, each remaining repository failed at once with `SBOM API rate wait: reset in ...: rate limit window resets after deadline`, a failed repository was forgotten and asked for again from the top of the list on the next sweep, and a secondary limit paused only the one read that met it. A sweep now asks GitHub for at most 120 SBOMs, the repositories attempted longest ago first, and a repository whose tree is unchanged is still served from its stored SBOM. The attempt time and a retry delay (12 hours for a repository without the dependency graph, one hour for any other failed read) are remembered per repository, a rate-limited read stops the rest of the sweep's reads, and a secondary limit now holds back every read on the token. A repository whose SBOM was not read keeps `sbom_coverage: unknown`; one whose dependency graph is off reports `sbom_coverage: not_enabled`, which no later sweep can change, so it neither keeps the sweep partial nor counts as waiting to be read.
- A sweep that left SBOMs unread said so only in a warning per repository. The connector's note now counts the outcomes ("SBOM read for 800 of 950 repositories; 120 deferred to later sweeps by the per-sweep read budget or a retry delay, ..."), and the coverage report gains a "repos with a complete SBOM read" stage beside "repos with an SBOM".
- The context of a supply-chain finding reported `repo_read: complete` and "No repository dependency link was found for this package in the graph" while most repository SBOMs had never been read. `repo_read` is now `unknown` while any readable repository of the latest listing has not had its SBOM read (or none has); repositories whose dependency graph is off and repositories their owner's latest sweep no longer lists do not count, and a repository not seen for 48 hours counts as unread whatever its last sweep recorded, since its dependency edges have aged out, so a connector that stopped syncing reads `unknown` rather than `complete`. The narrative says the absence is unknown and how many SBOMs were read, and `repositories_without_sbom` counts the repositories with no dependency graph ("N repositories have no dependency graph and are not covered"); it is omitted when the coverage was not read, because the count is then unknown rather than 0. A failed coverage read is `unknown` too, a truncated lookup stays `truncated` and does not pay for the coverage read, and the reasoning fingerprint treats up to one unread SBOM in ten as unchanged, so one repository deferred for a sweep does not re-reason every supply-chain finding, while a repository turning its dependency graph off does. `repo_read` gains the value `unknown` in the API.
- The exposure of a supply-chain package finding read as unknown whenever any repository SBOM was unread, and that changed its reasoning fingerprint, so one SBOM deferred for a sweep sent every package finding back to the LLM. The context still says unknown; the fingerprint now judges exposure with the same 1-in-10 tolerance as the repository read. A package deployed only through a repository deployment link no longer reads "deployed (0 workloads run it at runtime)".
- GitHub code-scanning and secret-scanning alerts were written off as "unlicensed" whenever an alert listing answered 403, and the connector read as healthy. A 403 "Resource not accessible by integration" means the App was never granted the alerts permission, not that a repository lacks the feature. Such a 403 now marks the sweep partial with the connector note "GitHub App lacks Code scanning alerts: read" (or "Secret scanning alerts: read") and the number of repositories whose alerts are unknown, and once one repository is refused the rest are not asked for that kind. A 404, or a 403 saying code or secret scanning is disabled or Advanced Security is not enabled, is still a repository with no alerts to report, and any other 403 (a bare "Forbidden", "Repository access has been disabled", or one that only carries an `X-Accepted-GitHub-Permissions` header) is a failed read that marks the sweep partial. See [a missing alerts permission](docs/iam/identity-and-code-connectors.md#a-missing-alerts-permission).
- A sync's connector note now carries the collector's own reasons for a partial sweep (`collect.Result.PartialReasons`) beside the collection-deadline note.
- While the graph worker was starting or restarting (a deploy), `GET /api/dspm/summary`, `GET /api/dspm/stores` and `POST /api/graph/cypher` answered 500, dropping the worker's 503: the Data page then showed every tile as 0 under "Graph not ready", and Domains → Attack Surface said the graph may not be ready. The serve pod now maps a worker 503 (its own problem body, or a bare proxy 502/503/504) to a 503 naming the reason; the Data page tiles show — (unknown) with the error, and the Data, Domains and Identity graph panes show what failed. A refused or reset connection, an address that does not resolve and a failed dial (a restarting worker on Helm) are the same unavailable engine and answer 503 too.
- The Graph table's Score column showed `max_score` (the node's worst finding score, packages included, as of the last graph refresh) while the quick starts filter and order on `n.score` (the propagated graph risk), so "High-risk roles" (`score >= 81`) listed roles "scored 25–44", unsorted. The table now shows both, named apart: Graph risk (`score`, what the quick starts use) and Worst finding (`max_score`), each with a tooltip saying how it differs from the Assets page score. `GraphNode.score` is in the API contract.
- "Security groups open to 0.0.0.0/0" listed every exposed asset in any security group and never checked a world-open rule; it found 4 of the 27 groups the posture checks flag (it missed groups on possible-tier load balancers and unattached groups). A security group's `public_tier` now grades its ingress (1 when it fails a world-open ingress check, `checks.SGWorldOpen`, the union of the `aws-sg-open-*` and world-open admin-port checks; 3 when its ingress was not read), a world-open group is kept in the graph even when nothing is attached, and the quick start lists those groups with what they protect: the same set as the posture findings. The graph snapshot is rebuilt once (load revision 9). "Exposed K8s services" looked for exposed `k8s_service` assets, which never carry the exposure (it lands on the workloads a public Service selects), so it returned nothing by construction; it is now "Exposed K8s workloads". Examples that read Kubernetes data carry `requires_connector: kubernetes`: with no Kubernetes connector configured they leave the quick-start row and the library card says why. Only AWS groups are graded by those rules: any other provider's `security_group` (an Azure NSG, whose rules carry `*`, `Internet` and deny entries) has `public_tier` 3, unknown.
- "All IAM users" (13) and Identity → People (12) count different things; the example now says it lists IAM user rows, programmatic users included, not people.
- The Graph "Try:" suggestions offered the query that had just run, and running one left the previous quick start highlighted.
- Drift's Changed, Exposed and Removed filters showed a blank page, not even an empty state: they filtered in the browser over the 200-event feed, which a sweep of first sightings fills on its own. `GET /api/drift/events` takes `kind` (`new_asset`, `new_exposure`, `removed_exposure`, `changed`) and narrows the reads themselves, and returns `truncated`; each filter is its own read with an empty state, and Home's "nothing newly exposed" comes from a `kind=new_exposure` read rather than the capped feed.
- A Decisions Show filter with no matching decisions (Safe to fix, Needs approval) said "No agent decisions yet" beside a trail of thousands. The server filters were right (none of those decisions existed); the list now says no decisions match the filter and how many are on the trail. The action-class chips, which sum to every decision (3,485) rather than the escalation count (3,323), are labelled "all N decisions by proposed action". Home's "escalated" and the Decisions banner read the same summary; a difference between them is the trail growing between the two reads.
- A finding page's affected resource was plain text, so a posture or GuardDuty finding gave no way to its asset; it now links to the asset page.
- On a known-exploited package's finding page the belief panel's "Grounded in" evidence chip did not wrap and widened the page by about 170px at 1440px; it wraps.
- Identity → People called the account root "never logged in": the last-login label read `password_last_used_days`, which the root has none of, and ignored `root_last_used`. The root now reads `root_last_used` (never when the credential report says so, unknown when it was not read), and any IAM user with no last-use field reads "last login unknown" instead of "never logged in".
- Domains → Cleared said "No auto dismissed candidates", the wire status; it now says "No cleared candidates."
- Expanding a findings group fetched `/api/findings/<id>` once per instance (about 96 requests for one group); only the first 10 rows prefetch their preview, the rest fetch when opened.
- Findings "Start here" listed internet-exposure findings (public database ports, a public EKS API, Lambda URLs without IAM auth, open admin ports) and "AWS root account has no MFA" as safe to fix: an unknown environment and an unknown reach both counted as safe. Safe now needs positive evidence: the resource was seen in the last 7 days, nothing depends on it, it is tagged staging or dev, and the reach walk measured no internet path. Exposure checks and identities (root, users, roles) never qualify. The finding page shows the same safety class as the list (`safety_class`), and rows whose short resource name would repeat show the account. Enrichment logic version v18 re-grades every finding once.
- The fix-safety block was headed "Safe to fix" beside VERIFY FIRST or RISKY, and said "removing it should not break other assets" for fixes that remove nothing (enabling root MFA, adding Lambda auth). It now reads "Fix safety" with one statement built from what the fix does and what depends on the resource; unknown dependents read as unknown, and an ungraded resource (a package with 24 dependents) reads "Not graded".
- A finding with observed public access (a Lambda URL without IAM auth) read CRITICAL and "Not urgent", with a reach factor saying "modeled internet path". Its routine reason and badge now say it is exposed with no exploit evidence, and a directly internet-facing reach factor says public access was observed.
- A privesc finding's score factor said "1 reachable assets" while its decision trace said 3. They are the same walk read at different times: the factor now says "1 reachable asset at the last scoring", and the trace labels its count as decision-time and names the live count when that differs.
- Findings' type, provider and search filters ran in the browser over the top 500 checks (grouped) or the loaded page (instances), so `category=audit`, `provider=gcp` or `q=flow log` said "0 matching" while matches existed. `GET /api/findings` and `GET /api/findings/clusters` take `category`, `provider`, `q` and `checks`, applied on the server before the cap (an unknown category or provider is a 400), and the truncation note describes the filtered set. A search shorter than 2 characters is a 400 (it would match nearly every finding), and the page does not send one.
- Changing a filter on the Must-fix class or Start here tab silently switched to All. The tab now stays and filters its own list; the band and check filters, which apply on All only, say so with a link to All.
- The Findings "Critical" chip was the top score band, not severity, so a CRITICAL-severity finding was not under it. Band chips and labels now read "Top band", "High band" and "Medium band".
- A long check id on the Must-fix list overflowed the page at phone width; it wraps.
- The graph examples' regression corpus (`internal/cypher/testdata/corpus/examples.cypher`) is regenerated for the changed quick starts.
- The Assets minimum-score chips filtered the hidden `graph_base_score`, so "≥85" listed assets whose Risk read 21–50. They now filter the risk the list shows, through a new `min_risk` parameter on `GET /api/assets` (resources whose open findings score at least that much; more than 2000 matching ids is a 422). `min_score` keeps its base-score meaning. The id set is read with argMax over those ids, not the filtered FINAL the inventory list uses, and combining `min_risk` with `min_score` is a 400.
- A container image or VM row showed its own findings ("risk 14 · 1 finding") beside a detail page with at least 325 findings on its packages. The row now says "own findings" and points to the asset page for the package findings.
- Domains → Attack Surface showed only confirmed exposures (about 17 EC2 and Lambda nodes) while Assets → Internet-facing only listed 92 (load balancers, EKS, CloudFront, API gateways, RDS): the surface matched `{exposed: 1}`, the confirmed tier, and those assets are at the possible tier. It now matches the exposure edge at every tier, Kubernetes workloads included, counts exposed assets rather than graph nodes, and says what it counts. The console example that lists only confirmed exposure is titled "Confirmed internet exposure".
- The Data page's "All classified" tile (526) opened a "Data risk" list of 494: the page limit counted store–class rows and the node budget was spent on the data-class nodes. The list holds up to 500 stores and says when there are more.
- A record in a private DNS zone showed its name as a public address; it is shown as a private name, and the detail page labels it "Domain (private zone)".
- Asset change history recorded "Organization membership" changes whose only difference was `observed_at`, shown as raw JSON. Those re-stamps are no longer written or served, and a change between two JSON documents shows the fields that differ.
- A package's provider chip says it names the package source (a VM inventory or a repository SBOM), not an owner, which is why a package found on an EC2 host reads AWS while image packages read unattributed.
- "AWS root account has no MFA" showed "0 reachable assets", "Isolated" and "0 dependents": the root is an `iam_user` row, a walkable type, so the walk ran and returned only the seed. The graph does not model what the account root reaches, so its blast radius and dependents now read unmeasured with that reason on the finding, the asset page and in the decide prompt (`graphschema.BlastUnwalkedSeedReason`), and an account's own blast radius names why it is not walked.
- A GuardDuty decision said "the graph shows the role is not privileged" while the role's privilege tier was unknown: the decide prompt asked for "not privileged" as a measured fact and carried no tier. The prompt, the finding context (`exposure.privilege_tier`) and the decision webhook now carry the CIEM tier, only `standard` reads as not privileged, and a rationale that calls an ungraded identity unprivileged, or a blast radius zero when it was not measured, escalates to a person. Cached plans re-reason once (reasoning cache v3). The decision webhook adds `context.privesc_peer_finding` and `context.privilege_tier`; `context.privileged` stays, deprecated, with its old meaning (the privesc peer flag), so existing receivers do not break.
- A GuardDuty finding on an IAM role showed the detector's region (us-west-2) as the resource's region while the asset read global; the finding shows the asset's region and "Detected in" for the detector's.
- Asset pages name what their count measures: a package's header read "Blast radius 24 connected" for its dependents and now reads "Dependents"; the asset header's "connected" is labelled by direction. "Privilege-escalation paths shown above" appears only when one is listed.
- The decision trace says why a recorded zero blast radius no longer holds and flags the rationale written over it; observe decisions on packages had said "measured zero blast radius".
- A setuptools title ended in "…legacy wheel installation Description": the OSV summary carries a pasted section heading, which advisory summaries now drop. Plan text also drops a stray closing quote and a doubled final stop, and keeps ellipses, quoted words and abbreviations.
- Home's "findings scored below the pipeline threshold" tile linked `band=monitor`, which Findings ignored, so it opened All with the monitor band folded away. `band=monitor` now lists the monitor-band checks, shown.
- Findings opens on three tabs, each labelled with its count: **Urgent** (was "Must-fix class": the `must_fix` class, with a "why urgent" chip on each row built from its reason — reach, KEV, active threat, privilege escalation, blast 5+, leaked live key — and an empty state that links the elevated set), **Quick wins** (was "Start here": low-risk fixes with evidence they are not internet-facing or production; unknown never qualifies) and **All**, the default when Urgent is empty and for any link carrying a filter. `?view=mustFix` and `?view=startHere` links still land on the tabs that replaced them. `GET /api/findings/summary` and MCP `get_findings_summary` add `quick_wins`, the Quick wins tab's count, and Findings takes a `class` filter (an urgency class, listed as instances). Home's top-band card reads "N findings scored 81+ — score band, not the Urgent set" and opens All on that band; a new Home Urgent card counts and opens the Urgent tab, so Home and Findings show the same number.

## [0.1.7] - 2026-12-23

### Added
- MCP: read-only tools for the rest of what the UI shows, built from the same code as their REST endpoints (`list_notes` pages with `next_cursor` instead of a header, and `list_finding_clusters` and `list_phishing_candidates` take a `limit` and put their counts first): `list_finding_clusters` (the grouped Findings view), `get_finding_belief` (the adjudicator's belief on a finding), `list_intel_domains` and `list_phishing_candidates`, `list_notes`, `list_note_suggestions` and `get_note_gaps` (the last two admin only, the gaps from a signed-in session only), `list_saved_queries` and `get_policy`. They cover the whole estate, so a credential limited to some accounts cannot call them. API keys, OAuth clients, users, alert channels and login are deliberately not exposed. See [agent access](docs/agent-access.md).
- `GET /api/assets/{id}/locations` says where a package is installed: the container images with a fresh `runs_package` edge to it (repository, tag, digest, account, region, `in_registry`, `pushed_at`), the live workloads running each image, and the repositories linked to it with the provenance and confidence of the link. For a container image it lists the image itself. The image list is capped (`limit`, default 50, at most 200) and says when it is cut (`truncated`), a workload read that was cut short marks the affected images `running_known: false`, an image no evidence links to a repository is `owner_known: false` (unknown, not "unowned"), and a failed read is a 503. An account-limited MCP credential sees only the images of its accounts, with no owners and no count of non-image runners (neither can be limited to its accounts). A package's virtual machines are counted apart from its images and never use up the image limit. One row is one image digest, so several tags of the same digest show one.
- The package asset page has an "Installed in" table (image, short digest, account, region, running workloads or "registry only", source repository), a finding on a package shows the same summary with a link to the package page so a reader knows what to rebuild, and MCP `get_asset_context` returns the block as `locations` with `known` flags.

### Fixed
- Enrichment graded IAM roles "safe to fix" on an empty dependents count and, for a must-fix finding, the consistency gate then logged `scoring-consistency invariant violated` (`inv4_safe_must_fix`) on every pass. A role's callers leave no edge in the graph (people assume an IAM Identity Center role through the IdP), so zero dependents is a lower bound, not a measurement. An Identity Center role (`/aws-reserved/sso.amazonaws.com/`) now carries no safety class, like a service-linked role, and any other IAM role is "safe" only with idle evidence, a last-used date observed 90 or more days ago (a role AWS reports as never used counts only if it was created at least 90 days ago): recently used is "risky", unobserved or too new to judge is "caution". The enrichment logic version is now v8, so findings re-enrich once after the upgrade.
- An AWS connector was flagged `partially_stale` on every sweep because Amazon Connect answers `ListInstances` with a 400 `InvalidRequestException` with no message in a region where it is not set up, and that was logged as `connect service collection skipped`. That exact answer (API error code, HTTP 400 and empty message, on the first page of a listing that sends no parameters) is now withdrawn as not offered in the region, like a regional endpoint that does not resolve: it needs the region's core EC2 read to have succeeded, it never marks the `connect:instances` scope complete, so Connect instances seen there earlier are not retired, and it is logged. Access denied, throttling, any other 400, a message the match does not expect and a 400 on a later page stay skipped collectors that flag the sweep partial.
- A connector for a large AWS account could never sync. Collection ran for the whole 30 minute job timeout, so every step after it failed at once with `context deadline exceeded` (`load-set marker: Begin: ...`) and everything collected was thrown away on every run. Collection now has its own deadline, the job deadline less a 10 minute reserve for the write phase, measured from when the job starts running (after capacity admission). A collection that reaches it keeps what it read and writes it as a partial sweep, handled like an explicit skip: regions and global services it did not read are named in the connector's `sync_error` ("collection exceeded its time budget (20m0s); 3 scopes not read: ..."), none of their scopes counts as complete, so no asset or finding in them is retired or resolved as `resource_gone`, and repeated cut-offs turn `partially_stale` on. A collector that returns an error at the deadline fails the sync with an error naming the budget instead. The note shows on the Connectors page as an amber partial-sync note, not a red failure (`sync_error` can now be set beside status `ok`). A partial sweep does not mark the check backfill or the day's time-dependent re-check done, so new and date-based checks still run on every asset once a complete sweep reads them, and the next AWS sweep starts with the regions and global services the last one left unread, so a large account cut off every time still reads its whole estate across sweeps (the order is kept in memory, so a worker restart resets it). Each sync now logs one `connector sync phases` line with the collect, diff and write durations and the time each region took.
- A failure to obtain AWS credentials during cost collection was logged as `AWS denied Cost Explorer; grant the permission to the connector role`, which sent operators to fix a permission that was never evaluated. Only a Cost Explorer API error (`AccessDenied`, `UnauthorizedOperation` and the like, matched on the smithy error code) is now reported as a denial. A credential refresh failure, including an STS `AccessDenied` on assuming the connector role, gets its own `credential_error` outcome, log line and Cost page message.
- A package's asset page showed the provider, cluster, account and `image_ref` of whichever image last wrote the shared package row (for example provider `kubernetes`, account "—" and one ECR repository), and its blast radius defaulted to outgoing and read "Isolated — nothing reachable" for a package that many images ship. The page now shows "Installed in N images across M accounts (K running)", defaults a package to "Reached by", and no asset page says "Isolated" unless the reached-by walk (and, for a package, its install locations) was read and found nothing; a read that failed says "Unknown".

## [0.1.6] - 2026-12-23

### Added
- MCP: an agent can now reproduce the numbers the Findings and Assets pages show. `list_findings` takes `resource_id`, `check_id`, `owner`, `environment`, `min_score`, `must_fix`, `safe`, `include_resolved`, `sort`, `limit` and `cursor`, validated by the parser `GET /api/findings` uses, and `search_assets` takes `provider`, `region`, `account_id`, `exposed`, `min_score` and `cursor`; both return `next_cursor` on a full page. New read-only tools `get_findings_summary` and `get_asset_summary` return the same counts as `GET /api/findings/summary` and `GET /api/assets/summary`. They cover the whole estate, so a credential limited to some accounts cannot call them. `GET /api/findings/summary` also returns `unenriched`, the open findings with no score band yet, and Home reads it instead of subtracting the bands in the browser.
- MCP: read-only tools for the remaining summary pages, so an agent sees what the UI shows: `get_identity_summary`, `get_dspm_summary`, `get_cost_summary`, `get_llm_usage` (admin only), `get_decisions_summary`, `list_decisions`, `get_review_queue`, `list_drift_events` and `list_suppressions`, each returning the shape of its REST endpoint. `get_graph_stats` adds the `GET /api/graph/status` fields (`state`, `stale_seconds`, `worker_capacity`), and `get_compliance` returns the `GET /api/compliance` shape with a per-framework rollup. See [agent access](docs/agent-access.md).

### Changed
- Load balancer, Classic ELB and ECS service exposure is now `possible` instead of `confirmed` until path evaluation lands, and so are Azure web app, application gateway, load balancer and public IP exposure and GCP forwarding rule exposure. The graph `exposed` flag and the confirmed-exposure counts drop these assets until a collector or evaluator proves a path; the reach BFS still seeds them at the possible tier. Edges written before this release without a tier are possible until the next correlate sweep restamps them. Findings on a possible-tier entry point score one reach step lower (the direct-exposure weight 18 becomes 14, and the one-hop weight 14 becomes 10): an honest grade, not a regression.
- **Breaking:** MCP: `list_findings` now returns `{findings, count, next_cursor}` instead of a bare array and sorts by score, highest first, like `GET /api/findings` (it listed newest first); pass `sort: detected` for the old order. `search_assets` no longer claims finding counts in its description: its rows never carried them. Use `list_findings` with `resource_id`.

### Fixed
- An internet-facing load balancer, ECS service or open Lambda URL graded `possible` was read as not exposed by three consumers that counted confirmed edges only: the fix-safety band (it could be marked "safe" and enter the Start-here worklist), the adjudicator's exposed-edge witness (a demotion of it passed ungated), and the drift analyst's `internet_facing`. They now ask whether the resource has an exposure edge of any tier but none.
- `POST /api/context/alert` and the MCP alert tool reported a possible-tier load balancer or ECS service as exposure known and not exposed, and the workload investigation and runtime impact said "no internet route found" whenever their walk found no route. Both now use the asset's exposure tier: possible is reported as exposed, and an exposure no completed sweep covered is unknown. The alert exposure section adds `exposure_tier`.
- A large connector sync stamped every ClickHouse batch with the time the upsert began, so a later batch could be inserted minutes after its stamp. Each batch now takes its stamp when it is written.
- The asset detail panel called an asset "Internet-exposed" whenever it had a public IP or a domain, and "Internet-facing" for any EC2 with a public IP or any load balancer by scheme, so every S3 bucket, internal load balancer and IAM-auth Lambda URL read as exposed while exposed ECS and EKS workloads read as private. It now shows the backend's graded tier: "Internet-exposed (confirmed)", "Possibly internet-exposed", "Not internet-exposed" (only when the exposure edges were read and hold none) or "Exposure unknown". `GET /api/assets/{id}` adds `exposure_tier` (`confirmed|possible|none|unknown`); `none` needs an exposure-evaluated type, no exposure claim in the asset's metadata and a completed internet reachability sweep, inside the freshness window, newer than the asset's last write. The RDS chip reads "Exposure unknown" when `publicly_accessible` is absent. The REST `exposed=true` filter is unchanged and still matches an exposed_to_internet edge of any tier.
- A chain `maxReachDepth` moves long behind a `possible` exposure seed was served as definitively unreachable, which dropped its reach weight and marked findings "contained". It is now served as unknown.
- The internet-facing load balancer and entry-point graph queries (`iac_orphan_lbs`, `unprotected_internet_facing_lbs`, `zombie_lbs`, `internet_exposed_high_risk`, `attack_path_internet_to_iam`, `prioritised_scan_targets`) required the confirmed-only `exposed` flag and returned nothing for possible-tier assets. They now match the edge at every tier; a returned node's `exposed = 1` means confirmed.
- Exposure edges and assets with no `public_access` tier were read as confirmed in the correlate edge default, the graph reach seed and the ClickHouse exposure point query, and a `public_access` tier was missing from the AWS load balancer, Classic ELB and ECS collectors and from the Azure web app, application gateway, load balancer and public IP, and GCP forwarding rule collectors. An ECS service reachable only through its load balancer, and a load balancer admitting only a CloudFront prefix list, were shown as confirmed exposed. A missing tier is now possible everywhere, every managed exposure producer states one, and S3 and GCS exposure edges state `confirmed`. A correlate test covers every producer type.
- A Lambda function with an unauthenticated Function URL whose resource policy could not be read was graded confirmed exposure, because the missing `public_access` key defaults to confirmed. The collector now stamps `public_access=possible` for it.
- The image scan reported registry artifacts that are not container images as failed scans: BuildKit attestation manifests (`corrupt layer: archive/tar: invalid tar header`), Helm charts stored in a registry (`image carries no readable package manifests`), and cosign signatures or SBOM artifacts. Each raised a "could not be scanned" finding and went into retry backoff. The scanner now reads the manifest first and skips an artifact only when every layer is an attestation, signature, SBOM or Helm type, logging it as not a container image. The config type alone never causes a skip, so an image with a relabelled config over real filesystem layers is still scanned. A skipped artifact raises no finding and no failure, and a scan-failed finding left by an earlier sweep is closed. An image with an unrecognised layer type is still scanned, and still fails visibly if its layers cannot be read.
- On ClickHouse Cloud, where each pooled connection can reach a different replica, a read could miss rows another connection had just inserted and act on that. The graph worker could read the load set from a lagging replica, see an unchanged digest, skip the rebuild and keep a stale graph until the 2 hour safety interval; partial correlation could find none of the assets it was triggered for and do nothing; the finding-change page and enrichment hydration could end a batch early or drop findings as deleted; asset retirement could miss a fresh sighting and resolve findings as `resource_gone`; and resolving a finding could write back a stale row over a newer sync. These reads now run with `select_sequential_consistency` (one Keeper round trip each, a no-op on single-node MergeTree), through `dbutil.ReadOwnWrites` in `pkg/db`.
- `aws-privesc-16` (and every other privilege-escalation rule) flagged AWS service-linked roles, for example the IAM Identity Center role whose `UpdateAssumeRolePolicy`, `AttachRolePolicy` and `PutRolePolicy` permissions are scoped to `arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*`. Only the AWS service can assume such a role, so nobody can take the path. A role under the reserved `/aws-service-role/` ARN whose trust policy admits only AWS service principals now raises no path and gets no risk bump. A resource scope alone does not exempt a path, since a reachable role that can rewrite the trust of Identity Center's reserved roles can become them; and a service-linked role whose trust entry was not read, a customer workload role with service-only trust, and a role that merely imitates the reserved path keep their findings. Open findings on such roles are closed by one full-asset backfill per connector at the next sync after upgrade, because the backfill fingerprint now includes a CIEM logic version.
- The decide reasoner accepted a plan whose summary was a placeholder such as `x`, because only an empty string was rejected, so a decision could be recorded with an action class and no reasoning. A summary or rationale with fewer than 8 or 16 letters or digits, or that is a bare placeholder (`n/a`, `none`, the field name echoed back and similar), now takes the same single retry an empty one does; if the retry is also a placeholder the decide job is cancelled instead of retried (a retry would spend two more LLM calls on the same prompt) and no decision is recorded, so the finding stays undecided until it is next enriched.
- A decision could record `blast_radius: 0` as measured while the finding's context showed assets reachable from the same resource. The worker walks an in-memory topology that drops edges to pruned assets, so a resource whose neighbours were pruned looked like one that touches nothing. A walk that finds no neighbour is now confirmed against ClickHouse, and a seed ClickHouse does not hold either is unmeasured. The finding context also withdraws a recorded zero (`reasoning.blast_radius_known: false`) when its own live walk reaches assets, since which walk is right cannot be known. A walk that crosses a node which lost neighbours to pruning (not only a seed with none left) is a lower bound, so it now takes the ClickHouse walk too, and the radius is unmeasured when that fails.
- A service that a load balancer or ingress routes to reported `dependents=0` as a measurement, so a destructive fix on it could be banded safe: `routes_to` was missing from the shared dependent edge types. It now counts, in both the finding's `safety_class` and the reasoner's impact assessment. An AWS service-linked role (IAM path `/aws-service-role/`) now reports its dependents as unknown, with no `safety_class` and the destructive band `risky`, because AWS depends on it from inside the service with no edge in the graph.
- The decide reasoner was told `internet_facing=false` as a measured fact for a service behind an internet-facing load balancer, because exposure came only from exposure findings on the same resource id. It now also reads the resource's `exposed_to_internet` edges: a confirmed edge is `internet_facing=true`, a possible-tier edge is `possible`, and `false` is printed only when both the edges and the peer findings were read and show none. When the edge read failed (or no lineage reader is wired) the line is `unknown`, a destructive action's safety band stays `risky`, the adjudicator treats exposure as unmeasured, and the exposure state is part of the reasoning fingerprint. The system prompt now names its real source instead of "graph topology".
- After upgrading, every open finding is re-enriched once (enrichment logic version v7), so findings scored before the exposure-tier changes, for example a fix rated safe on a resource the internet may reach, are re-scored instead of keeping their cached result.

## [0.1.5] - 2026-12-23

### Fixed
- On ClickHouse Cloud, every full correlation sweep could fail with `PublishFindingRisk: pinned 0 rows, expected N`. The pooled connections reach different replicas, and the pin and its count read the rows the same publish had just inserted on another connection; a replica that had not yet caught up saw none of them. Both reads now use `select_sequential_consistency=1`, which makes a SharedMergeTree replica catch up with every acknowledged insert first and is ignored by a single-node MergeTree. The count check still fails the publish when rows are missing.
- The AWS SSM compliance read sent a `ResourceType` filter that AWS rejects on `ListResourceComplianceSummaries`, so every Patch and Association listing failed and no instance ever got a compliance verdict. It now filters by compliance type only and keeps the `ManagedInstance` summaries itself, and the test fake rejects filter keys AWS does not accept.
- With no LLM provider configured (the default), every finding's decide job failed and was retried with backoff, producing a steady stream of errored jobs. The job is now cancelled instead, with no decision recorded, and once a provider is configured a finding is re-decided when it next changes, or when the sweep re-enriches it after `ENRICH_MAX_AGE`; a large backlog drains over several sweeps. See [LLM providers](docs/llm-providers.md).
- The blast-radius score source logged a warning per finding when the graph engine had not yet loaded a finding's resource, the normal state between a sync and the next graph rebuild (thousands of lines on a first sync). That case now logs at debug level; other engine errors still warn, and the ClickHouse fallback and scores are unchanged.
- AWS SSM inventory and compliance reads now retry throttled calls up to 8 times with backoff capped at 30 seconds, and no longer run out of the SDK's client-side retry quota during a burst. Before, they gave up after three attempts under `ThrottlingException: Rate exceeded`, leaving the instance with a stale cache entry or `inventory_pending`, or a whole region stamped `package_inventory=none` for that sweep.
- AWS SSM inventory and compliance reads now retry throttled calls up to 8 times (adaptive mode, backoff capped at 30 seconds), and each region's managed-node and compliance listings are cut off after 90 seconds so a sustained throttle cannot eat the sync deadline. Before, they gave up after three attempts under `ThrottlingException: Rate exceeded`, leaving the instance with a stale cache entry or `inventory_pending`, or a whole region stamped `package_inventory=none` for that sweep.
- MCP: argument mistakes now answer invalid params (`-32602`) with the reason instead of the generic `tool execution failed`: a missing `query` on `search_assets` and `run_cypher`, an empty `question` on `graph_query`, a `limit`, `max_nodes` or `max_edges` that is not a number, an unknown `severity` on `list_findings` (before, `HIGH` or `bogus` returned an empty list and a non-string was ignored), and an asset or finding id that does not exist in `get_asset_context` and `get_finding_context`. `search_assets` clamps `limit` to 1 to 50 (0 or less no longer meant 100), and `run_cypher` applies the same default and hard caps as `POST /api/graph/cypher` (0 or less no longer meant the hard cap). `graph_query` with no LLM provider configured now says so and points at `run_cypher`.
- `GET /api/findings` answers 400 for an unknown `severity` (as its OpenAPI already documents) instead of an empty page.
- MCP `list_findings` and `investigate_resource` rows carry `enrichment_state`, and `enriched_at` is `null` for a finding that was never enriched. Before, an unenriched finding showed `"Score":0` and `"EnrichedAt":"1970-01-01T00:00:00Z"` with nothing saying it was never scored.

### Changed
- MCP: finding rows in `list_findings` and `investigate_resource` now use the snake_case keys of `GET /api/findings` (`id`, `check_id`, `resource_id`, `score`, `score_band`, `detected_at` and so on) instead of the Go field names (`ID`, `CheckID`, `ResourceID`, `Score`, ...). Timestamps that are unset or hold the epoch are `null`, and each row carries `enrichment_state`. A client that read the old capitalised keys must switch. The suppression keys are unchanged. `get_finding_context` and `get_asset_context` still use the Go field names; that is a separate change.
- The hourly malicious-packages feed job no longer stalls on one bad file. A record that is not a JSON `MAL-*` advisory (invalid JSON, missing or non-`MAL-` id), or that is gone at the pinned commit because a later commit in the same batch removed it, failed every run on the same file, so the watermark never moved and each retry spent more of GitHub's 60-requests-per-hour unauthenticated quota until it returned 403s. Such files are now skipped, logged at error level with their path, counted in `graph_osv_malfeed_skipped_files_total{reason}` and the watermark advances; transport errors, 5xx and unreadable bodies still fail the run and retry. A skipped file is not clean: only the daily `refresh_osv` sweep can still find its advisory. A 403 or 429 that carries `Retry-After` or `X-RateLimit-Reset` now snoozes the job until the quota returns, instead of burning a retry attempt. `GITHUB_MALFEED_TOKEN` raises the limit to 5000 requests/hour.
- The hourly malicious-packages feed job no longer stalls on one bad file. A record that is not a `MAL-*` advisory (a JSON object with invalid JSON, or a missing or non-`MAL-` id), or that is gone at the pinned commit because a later commit in the same batch removed or renamed it, failed every run on the same file, so the watermark never moved and each retry spent more of GitHub's 60-requests-per-hour unauthenticated quota until it returned 403s. Such files are now skipped, logged at error level with their path, counted in `graph_osv_malfeed_skipped_files_total{reason}` and the watermark advances; transport errors, 5xx, empty or non-JSON bodies, a 404 nothing in the batch explains, and a batch whose files are all invalid still fail the run and retry. A skipped file is not clean: `refresh_osv` skips packages scanned within 7 days, so its advisory may surface only after up to 7 days, or never if OSV also rejects the record. A 403 or 429 that carries `Retry-After`, or `X-RateLimit-Remaining: 0` plus `X-RateLimit-Reset`, now snoozes the job until the quota returns, instead of burning a retry attempt, and `graph_job_runs_total` records a snoozed job as `status="snoozed"` rather than `error`. `GITHUB_MALFEED_TOKEN` raises the limit to 5000 requests/hour.
- `GET /api/identity/summary` returns `staleness.stale_accounts: []` instead of `null` when no account is stale, as the API contract requires.
- A request with the wrong method for an API path (for example `GET /api/connectors/{id}`) now answers a 405 problem with `type: /errors/method-not-allowed`, `err_code: METHOD_NOT_ALLOWED` and an `Allow` header, instead of `type: /errors/internal` with no `err_code`.
- `GET /api/findings/{id}/code-fix` answers 404 for a finding that does not exist, as the finding detail does, instead of 200 with an empty `links` list. The endpoint's 404 is now in the OpenAPI contract.
- `POST /api/graph/cypher` returns `columns` in the query's `RETURN` order instead of alphabetical order.
- `GET /api/assets` cursor pagination no longer drops rows. The cursor's `last_seen` was bound as a seconds-precision timestamp against a nanosecond column, so after the first page every remaining row sharing the page's last second (a whole sync batch) was skipped, and the walk ended with an empty page that looked complete. The cursor is now bound as epoch nanoseconds.
- `GET /api/assets` returns 400 for an invalid `exposed` (not a boolean), `sort` (not `risk`), `limit` or `min_score` (not a non-negative integer) instead of ignoring it and returning an unfiltered page, matching `GET /api/findings`.
- CloudFront distributions now get an `exposed_to_internet` edge. `cloudfront_distribution` was missing from the internet-reachability rule and the correlation view, so enabled distributions never appeared in exposed lists or named queries such as all-exposed. An enabled distribution is a possible-tier entry point (WAF and origin access are not graded); a disabled one is recorded `public=false`, `public_access=none` and gets no edge.
- Lambda function URLs configured on an alias are now collected. The collector read only the unqualified URL (`$LATEST`), so a function whose public (`AuthType` NONE) URL lives on an alias was recorded as having no URL and read as not exposed. It now lists every URL with `lambda:ListFunctionUrlConfigs`, treats any NONE URL as public, and records `url_qualifiers`. A list that fails for another reason, such as a missing permission, leaves `url_auth_type` unknown instead of empty.
- A partial correlation now requests a graph rebuild after it publishes edges. Only a full sweep (or a tracked refresh) did, so edges from a partial stayed out of the graph until the next full correlation.
- While the worker graph holds no nodes, a finding's blast radius is reported as unmeasured instead of being walked in ClickHouse once per finding. Before, every finding missed its seed in the empty graph and fell back to a ClickHouse walk, which made enrichment during a rebuild expensive. The finding is re-enriched once the graph is built.
- While the worker graph holds no nodes, a finding's blast radius is reported as unmeasured instead of being walked in ClickHouse once per finding. Before, every finding missed its seed in the empty graph and fell back to a ClickHouse walk, which made enrichment during a rebuild expensive. The finding is re-enriched once the graph is built. If the graph can never be built, for example on a worker whose capacity permanently blocks it, the blast radius stays unmeasured instead of falling back to a ClickHouse measurement.
- A partial correlation requests a graph rebuild only while the worker graph is empty or not ready. Edges a partial publishes otherwise wait for the next full sweep, which rebuilds the graph. Before, they stayed out of an empty graph until then. Each rebuild after a partial is a full heavy phase, so requesting one per partial would have drained light work about once a minute.
- A graph rebuild now has its own admission window, longer than the longest light job, and a separate 10-minute execution budget. Before, waiting for light work to drain used up the job timeout, the build failed and spent one of its two attempts, and a second failure discarded the rebuild until the next full correlation. A rebuild whose window expires now snoozes without spending an attempt; one refused for memory headroom, or cancelled by memory pressure, fails normally, so its two attempts bound it instead of the worker snoozing it forever. A rebuild into an empty graph is also admitted ahead of waiting feed refreshes, which could otherwise keep a first build out until its window expired.
- The worker logs `worker capacity changed` only when the capacity state changes, not on every change of its reason. While a graph phase and a correlation both waited for admission the reason alternated about once a second and flooded the log.

## [0.1.4] - 2026-12-22

### Added
- `graph user totp --email <user> --remove` clears an enrolled TOTP secret, `graph user password --email <user>` sets a new generated password (or `--password`) and ends that user's sessions, and `graph user list` prints each user's email, role, whether 2FA is on and whether the account is disabled. Before, TOTP enrolled by mistake could only be re-enrolled, never turned off, and a lost authenticator or password had no recovery path. Both writes are audited (`auth.totp_remove`, `auth.password_reset`; actor `cli`). See [Admin MFA](docs/security-hardening.md#admin-mfa) and the new Sign-in modes section of [deploy/README.md](deploy/README.md#sign-in-modes).

- `LLM_PURPOSE_MODELS` (`purpose=model` pairs for `chat`, `nl_query`, `refine` and `ct_triage`; Helm `llm.purposeModels`) runs those purposes on another model, for example a cheaper one for query translation. Unset changes nothing. `reason`, `adjudicate` and `drift_analysis` stay pinned and are rejected at startup. See [LLM providers](docs/llm-providers.md).

### Fixed
- LLM budget reservations now price the model a call will actually use. A call that picks its model by tier was reserved at the `"*"` price (or the high default) instead of its real model's price, so a `"*"` of zero for a local model made tier calls reserve nothing. Failed calls are recorded under that model instead of `unknown`, and the OpenAI-format backend records the model the response names (a gateway may route elsewhere), falling back to the requested one.

### Changed
- MCP: a tool that ran and failed now returns a normal response with `isError: true` and the text `tool execution failed`, as the MCP specification says, instead of JSON-RPC error `-32603`. Role, grant, approval, rate-limit and budget refusals, invalid params and unknown tools keep their JSON-RPC codes; `-32603` remains for an outcome-unknown execution and for `run_cypher` resource-limit and timeout errors. A tool result payload over 100 KiB is cut before fencing and a `[truncated: ...]` notice follows in a second content block. See [agent access](docs/agent-access.md#tool-results-and-errors).
- The login page hides the authenticator code field on a deployment where no TOTP is in use. `GET /api/auth/providers` adds `totp_possible` to the `password` entry: true when `REQUIRE_ADMIN_TOTP` is on or any account has TOTP enrolled (disabled and IdP-bound accounts included, since a bound account keeps its password), and also when that lookup fails. It is deployment-wide, not per account, so it reveals that the deployment uses 2FA somewhere and nothing about any email. Cached for 30 seconds. `POST /api/auth/login` is unchanged.

## [0.1.3] - 2026-12-20

### Added
- GitHub posture, from the design in `docs/specs/github-org-posture.md`: 32 new checks over data the connector already reads, plus new optional reads. A key is written only when GitHub returned a known value; anything unread, forbidden, truncated or null leaves the key out, and the check neither fires nor closes a finding. Stages 1 to 3 were tested against fixtures only and the severities are proposals.
  - Review rules and rulesets: `github-repo-no-required-review`, `-admins-bypass-review`, `-stale-reviews-not-dismissed`, `-force-push-allowed`, `-ruleset-bypass-actors` and `-no-required-status-checks`.
  - Third-party GitHub Apps: `github-app-third-party-admin-permission`, `-all-repos-write` and `-suspended-installed`. These read the installation list, so they need the optional organization Administration: read permission and raise nothing without it.
  - Workflow lint, from the workflow files already fetched (no new requests): unpinned third-party actions, missing `permissions:`, `write-all`, `pull_request_target` checkouts of pull request code, expression injection, `workflow_run` artifact downloads and self-hosted runners in public repositories. Four of the seven are raised one level when the workflow exchanges its OIDC token for a GitHub App token (GitHub's workload federation). A runner label that cannot be classified is unknown, not clean.
  - Repository settings: `github-repo-no-secret-scanning`, `-no-push-protection`, `-no-dependabot-alerts`, `-write-deploy-key` and `-no-security-policy`. They need one extra read per non-archived repository (`GET /repos/{owner}/{repo}`, eight at a time) and one more GraphQL query per 100 repositories; set `repo_security_settings: off` in the connector configuration (also offered in the connector form) to skip them. The two secret scanning checks can fire on private repositories that have no Secret Protection or GitHub Advanced Security licence.
  - Organization settings, organization Actions secrets and the fine-grained personal access token inventory (new `github_org` and `github_pat` assets and eleven checks), behind optional read-only organization permissions: Administration, Secrets and Personal access tokens. Built without a live installation to test against: what an installation token can read for the owner-gated fields and the token endpoints is unverified, and the collector omits anything it cannot read. See [connecting](docs/connecting.md) and [identity and code connectors](docs/iam/identity-and-code-connectors.md).
- ClickHouse Cloud (databases of engine `Shared`): migration 3 no longer refuses a fresh install. On a `Shared` database it recreates its seven tables after proving each is empty (`sync_state` may hold only migration 1's seed row, which is re-inserted), and still refuses a populated one; stop writers first. Every other non-`Atomic` engine keeps the original refusal, `Atomic` databases take the original path, and the released migration file is unchanged. `graph_migrate` also needs `SELECT` on `system.parts` on this path. A bootstrap runbook that stores no credentials is in `deploy/clickhouse-cloud/` (`README.md`, `grants.sql`, `bootstrap-users.sh`, `bootstrap-postgres.sh`, `scram_verifier.py`). The fresh-install SQL and migrations 1, 2 and 4 to 11 were replayed on a live ClickHouse Cloud service, and `bootstrap-users.sh` was run against it; the `graph migrate` binary itself has not yet been run against Cloud, and the Managed Postgres steps have been tested only against a stub. See [migrations](docs/migrations.md).

### Changed
- `github-no-branch-protection` no longer fires on a repository whose default branch is bound by an active ruleset, or when the rules could not be read. Expect fewer of these findings on organizations that use rulesets.
- Without repository Administration (read or write) on the installation token, branch protection, rulesets, review rules and the repository settings are no longer requested: they stay unknown and raise no finding.
- The fixture request ceilings for N repositories are now `7N+200` (`8N+200` with a pending software bill of materials poll), or `6N+200` and `7N+200` with `repo_security_settings: off`, plus up to 323 requests per organization when the optional organization permissions are granted (retries not counted). The scale fixture measured +1,010 requests at 1,000 repositories for the repository settings reads. The GraphQL cost of those reads is a static estimate.
- Workflows with a GitHub App token or cloud login step get a new asset ID when the broader untrusted-input detection now matches a job: a `merge_commit_sha` checkout or fetch, bracket-indexed contexts such as `github.event['pull_request']`, and the `workflow_run` display title, commit author and pull request branch contexts. The old IDs retire through the existing path. Workflows whose result does not change keep their ID. `github-app-key-untrusted-job`, `github-app-public-input-private-access` and `github-workflow-public-input-cloud-*` can raise new instances on those workflows. The first sweep after the upgrade re-derives every repository.

## [0.1.2] - 2026-12-15

### Fixed
- Releases carry the CLI binaries, `checksums.txt` and `install.sh`. The repository's releases are immutable, and the release workflow published the GitHub Release before attaching the binaries, so the 0.1.1 release has the image and its SBOMs but no CLI downloads. The release is now created as a draft and published once every asset is attached.

### Changed
- Cutting a release is its own step: merging to `main` no longer builds or publishes an image, and the release workflow checks for a green CI run on `main` instead of running CI again (see CONTRIBUTING, "Cutting a release"). The `edge` image is built nightly.

## [0.1.1] - 2026-12-15

The first published release. 0.1.0 was tagged but never published: its release verification failed on the synced-claim bug fixed below.

### Added
- Tagged work and precedents for code fixes ([ADR 108](docs/adr/108-code-fix-tags-and-precedents.md)). `plan_code_fix` and `propose_code_fix` give an admin agent a tag, a branch name `vulngraph/fix-<check>-<token>` and a `Vulngraph-Fix: <token>` trailer; the tracking job lists the open pull requests of repos with an outstanding tag (three pages of 100 at most, Pull requests: read only) and links a match through the same checks as `link_pull_request`. A tag is never authority: a fork's pull request, an unknown token and a pull request that fails a check are not linked. Credited merges become precedents by check, repo and path, and executed proposals the next sync confirms and findings fixed out of band are recorded with them; `plan_code_fix` and `get_asset_context` (`code_fix_precedents`) show up to three, as leads, with the channel (`pr`, `executor`, `out_of_band`). Unreadable precedents are `known: false`, never none. Migration 00038.
- Code fixes through pull requests ([ADR 107](docs/adr/107-code-fix-pull-requests.md)). Vulngraph still writes no code and its GitHub App stays read-only: the agent opens the pull request with its own GitHub access. The MCP tool `plan_code_fix` (read only; not available to a credential limited to some accounts) returns the target repo and path from `fix_location` and the visible declared claims (each with its `use`), the CODEOWNERS reviewers, the ground rules, the repo's observed review requirement and a `gate`: `pr_review` (the default branch requires an approving review by people and, where CODEOWNERS covers the path, a code owner's review, so GitHub's review is the approval) or `vulngraph_approval` (anything else, including a rule that could not be read: a person approves the plan first). It abstains, with a reason, when no repo and file is established. Under `vulngraph_approval` the agent files `propose_code_fix`; the repo and path are the plan's, a person approves the card on the Decisions page, and an approved `code_fix` proposal runs nothing: it never reaches the executor. `link_pull_request` records the pull request after Vulngraph reads it through its own App (the right repo and host, the default branch, a change to the planned path, and under `vulngraph_approval` an approved proposal). A job on the claims lane every ten minutes (at most 100 pull requests a run, none older than 30 days) tracks open, closed and merged; a finding resolved `fixed` after the merge reads "resolved after PR #N merged" (only the latest merged pull request of a finding is credited), and a merge with the resource seen unchanged a day later is flagged. The finding page shows the links; `GET /api/findings/{id}/code-fix`; proposals gain `kind`. The `pr_review` gate also needs the rule to bind administrators, stale approvals to be dismissed or the last push approved, no bypass actors (classic allowances and ruleset bypass actors, read with Administration: read) and a repo seen within the restamp interval plus the sync backoff ceiling plus a sync interval; only active rulesets with no bypass actor count. Under `vulngraph_approval` the pull request must be opened after the approval and not yet merged, the approver must still hold their authority, and one approval covers one pull request. Migrations 00036 and 00037.
- The GitHub collector observes the default branch's review requirement (classic branch protection and the active rulesets that apply to it) and stamps `review_required` (`true`, `false` or `unknown`), `review_count`, `codeowner_review`, `review_source`, `review_admin_enforced` and `review_dismisses_stale` on each repo asset. A rule that could not be read is `unknown`, never `false`, and is not carried forward from an earlier sweep.

### Changed
- Linking pull requests uses one more read-only GitHub App permission, Pull requests: read; grant it when you create the App. Without it `link_pull_request` refuses with the reason and the rest of the flow, the plan and the review observation, is unaffected. See [identity and code connectors](docs/iam/identity-and-code-connectors.md).

### Fixed
- Claims read from a repo's `.vulngraph/context.yaml` are stored. The insert left out the `NOT NULL` `body` column, so every synced claim failed and `note_context_sync` returned an error.

## [0.1.0] - 2026-12-15

The first release.

### Added
- Declarations as code: a repo can carry `.vulngraph/context.yaml` on its default branch (`version: 1`, `reviewers`, `runbook`, `tracker`, `escalation`, `rules`, `deploys`, optional `audience`). The GitHub collector reads it with CODEOWNERS' batching (50 repos a query, `HEAD` only, 64 KiB, dropped whole when larger) and stamps the repo asset with `context_file`, `context_sha`, `context_skipped` and `context_ignored`; the hourly worker job `note_context_sync` turns it into claims (`author_kind` `sync`, `origin` `sync:github`, `anchor` the blob SHA) checked by the same validators as a person's. A repo may declare facts about itself only: reviewers, runbook, tracker, escalation and rules are `answer` while the blob is unchanged and the file is read; that the repo deploys an account is a `lead` until a person accepts it or the account rollup shows the repo leading the account. A changed value is retired and added as new, a deleted file or a repo that left the inventory retires its claims, and an unreadable file withholds them without retiring anything. Claims can now attach to a repo (`subject_kind` `repo`, `owner/name`) and appear in an asset's `knowledge` block when `fix_location` names the repo (`repo_claims_unknown` when it could not be read) and in `search_knowledge`. Accepting a proposal takes the reviewer's `audience`. A repo is identified by its GitHub node id, so a re-created repo inherits no claim or acceptance; repo claims are `answer` only for the asset's strongest `fix_location` candidates (or a repo an accepted or observed `deploys_from` names), and leads otherwise; deleting a file's claim writes a tombstone that holds at that blob (a changed blob returns it as a lead), and an admin can ignore a repo's file (`PUT /api/notes/context-repos`, Settings → Agent knowledge → Repo context files); a file declares at most 5 accounts, and its leads are listed apart (`GET /api/notes?claims=proposed&origin=file`). Migration 00034.
- `GET /api/notes/export` and `POST /api/notes/import` (admin, session only): every declared claim as YAML grouped by subject, and an import that queues each entry as a proposal for review, authored by the importer, who cannot accept their own import. Export and Import buttons on the Knowledge page.
- Agents learn, people accept: the MCP tool `propose_knowledge` (admin-role keys, also for account-limited keys within their accounts) lets an agent propose a claim with evidence (at least one asset or finding it can read, plus an optional investigation id). A proposal is a `lead` that only the proposing credential reads back; every other credential, session and agent is served nothing, in the knowledge block, `fix_location`, `search_knowledge` and the ground-rules resource. A subject or reference the credential cannot see is refused like one that does not exist, an identical visible claim only gains a citation, and every accepted call gets the same answer. Proposals expire within 30 days and have their own caps (10 per subject, 200 per credential, 2,000 in all). A person accepts one with `POST /api/notes/{id}/confirm` and the reviewed `content_hash` as `if_hash` (the owner of the proposing key cannot; the audit row holds the whole claim) or rejects it; `GET /api/notes?claims=proposed` lists them for an admin session, and Settings → Agent knowledge shows them with their evidence, the proposing key and any declared claim they contradict. Knowledge items gain `status`, `confirmed_by`, `confirmed_at` and `verified_by_outcome`. Migration 00033.
- An attested `deploys_from` or `module_source` claim on an asset that the hourly recheck finds `fresh` while a finding on that asset was fixed after it was attested records `verified_by_outcome_at` and moves `verify_by` out 90 days (never past `expires_at`, once per fix, never for a proposal or a resource-gone resolution). It does not change the claim's status, check or `use`.
- Knowledge gaps: an API key's `get_asset_context` that finds no fix location and no fresh declared `deploys_from` is counted per asset and day (table `knowledge_gaps`, written in the background behind a bounded buffer that drops when full). `GET /api/notes/gaps` (admin) lists the assets looked up over 7 days by at least two distinct credentials, with the account's suggested `deploys_from` when its IaC supports one, and the Knowledge page shows them with a Declare button.
- Agent proposals on the Decisions page read as sentences: a plain headline ("Block all public access on bucket acme-public-reports") above the executor's exact plan, one line with the connector, account, proposing agent and age, the finding as a severity chip linking to it, a rationale that collapses after a few lines, and the raw ids under Details. `GET /api/agent/proposals` and the proposal responses gain `agent_name`, `connector_name`, `account_id`, `account_label`, `finding_title`, `finding_severity`, `resource_name` (resolved when read, never stored or taken from the agent, absent when a lookup fails) and `display_known`. The MCP proposal tools are unchanged; the server instructions ask agents to name findings by title and resources by name.
- Account claims are checked: a new hourly job `account_iac_rollup` (its own `rollup` queue) writes how each account's live resources split across the repos and CODEOWNERS teams that Terraform state and Kubernetes manifests declare them in (table `account_iac_rollup`, migration 00011, 7-day TTL), and the hourly `note_claim_recheck` now compares each `deploys_from`, `module_source`, `accountable_team` or `reviewers` claim on an account with that rollup. `fresh` needs the declared repo or team to lead with at least 50% (`AccountFreshShare`); another readable split is `contradicted` ("the declared repo deploys only N% of this account"); no rollup newer than 3 hours, nothing attributed, a failed read or an account not seen in 48 hours is `unknown`. A fresh account check can be an `answer`; an unchecked, stale or `unknown` one is `verify_first`.
- `GET /api/notes/suggestions` (admin) proposes `deploys_from` and `accountable_team` account claims where one repo or team holds at least 80% of an account's IaC-attributed resources (at least 20), with the coverage ("412 of 470 resources") and up to 5 exceptions, from `defined_in` edges only and with no model. Settings → Agent knowledge shows them with Accept (an ordinary `POST /api/notes`) and Dismiss.
- MCP: the `vulngraph://knowledge/ground-rules` resource lists the ground rules, runbooks, trackers and escalations declared for the estate and the caller's accounts, and `search_knowledge` finds claims by relation, subject and text, at most 20. Both apply the credential's audience and account scope on every read; a store failure is an error, never an empty answer. `fix_location` on `get_asset_context` shows `declared_team` and `declared_repo` beside the graph's evidence, with their own `use`; ownership routing does not read them.
- Agent skills: investigation procedures (`SKILL.md`, YAML frontmatter and a markdown body of at most 20 KB) that agents load on demand over MCP, installed like software and pinned by sha256 digest. A skill tells an agent how to investigate and never grants permission: every tool call is still checked and a change still needs a person's approval. One built-in skill ships, `find-fix-location`, which reads `fix_location` and `knowledge` in `get_asset_context`. An admin on a signed-in session installs, updates (a new revision, old ones kept; the new digest must be confirmed with `if_digest`, else 409), enables, requires and deletes estate skills in Settings → Agent skills or over `GET/POST /api/skills`, `POST /api/skills/preview`, `PATCH/DELETE /api/skills/{name}`; an API key, agent identity or OAuth token gets 403. New MCP tools `list_skills` and `get_skill`, and a `skills` hint (at most 5 names) on `investigate_resource` and `get_finding_context`. An API key can carry `allowed_skills`, like `allowed_tools`. Every change is audited (`skill.install`, `skill.update`, `skill.enable`, `skill.disable`, `skill.require`, `skill.unrequire`, `skill.delete`). See `docs/skills.md`. Migration 00035. Skills read from a repository and agent-proposed revisions are future work.
- Settings → Agent knowledge: list, declare and delete knowledge claims, and a read-only claims card on the asset page.
- Declared knowledge claims: an admin can declare facts no sync can observe (`deploys_from`, `module_source`, `accountable_team`, `reviewers`, `runbook`, `tracker`, `escalation`, `ground_rule`) on an asset, an account or the estate, with an audience of account ids and a `verify_by` date. `get_asset_context` and `investigate_resource` return them in a `knowledge` block, each with a `use` label (`answer`, `verify_first`, `lead`) computed from its age and an hourly recheck (`note_claim_recheck`, `CLAIM_RECHECK_MAX`) against the asset's `fix_location`: a claim is `fresh` only when the evidence names the declared repo or team, `contradicted` when it names another, and `unknown` when it names nothing. A claim that cannot be verified is withheld, never answered; an account-limited credential sees only claims in its audience. Extends `POST /api/notes` and `GET /api/notes?relation=` and adds `GET /api/notes?claims=all` (paged by `limit` and `cursor`). Migration 00032. No agent can declare a claim.
- VM disk cache inventory now uses a separate graph relationship. The CNAPPgoat assessment is 43 covered, 28 partial and 29 missing out of 100 scenarios. GCP VM Docker scenarios lack a disk reader; cached VM images alone do not qualify for the running-image end-of-life check.
- Disk scanning (`DISK_SCAN_CONTENTS=on`) lists the Docker images a VM's engine holds from its image index and joins each registry-pulled image to the VM with a `holds_image` inventory edge, so the existing image sweep scans it and its CVEs can be traced to the cached image. An image with no registry digest (built locally) or an unreadable index makes the VM's `disk_container_images` key `incomplete`, never clean. Docker only; the list is images held, not running. Migration 00031.
- A starter rule file for `MALWARE_RULES_FILE` (`docs/malware-rules/cryptominers.yar`): three original rules for cryptocurrency-miner option vocabulary, pool configuration files and wallet-carrying dropper scripts. An indicator, not a verdict; tested on synthetic samples only, and not loaded unless you mount it.
- A MITRE ATT&CK label set (`internal/checks/attack`, ATT&CK Enterprise v20.1) for 64 checks and the CIEM, secret and malware engines across 16 techniques, with a generated page (`docs/attack-coverage.md`, `go run ./cmd/attack-gen`) that a test keeps current. A label says a check flags a condition a technique relies on; it is not a detection, since no audit-log event is read. Techniques with no row are unlabelled, not irrelevant. There is no API or UI filter by technique yet.
- A GDPR technical-safeguards example mapping (`docs/frameworks/gdpr_security.yaml`) for `FRAMEWORKS_DIR`, covering Articles 5, 25, 32 and 33. It is derived by analogy from the HIPAA example, not from a published GDPR mapping, and every mapped requirement is marked so it can fail or show unknown but never pass. HIPAA, PCI DSS, ISO 27001 and SOC 2 examples already existed in the same directory.
- Two Azure Container Registry checks (`azure-acr-admin-user-enabled`, `azure-acr-anonymous-pull-enabled`) read the new registry assets. An unreported setting is unknown, not clean.
- The Terraform sweep translates `azurerm_container_registry` and `azurerm_managed_disk` (Azure) and `google_kms_crypto_key` and `google_bigquery_dataset` (GCP), so the matching cloud checks (registry access, disk exportability, key rotation, public and unencrypted datasets) also run on code before deploy. A value the configuration does not state, or a dataset another resource may add access entries to, leaves the setting unknown rather than clean.
- The secret rule pack grows by 73 provider formats (cloud and CI tokens, AI and developer-platform keys, payment, messaging and webhook secrets, PGP and age keys), about 100 in all. Each is a fixed prefix or shape; there is still no generic entropy or `password=` rule. Every rule has a sample test, and a hit carries a fingerprint, never the value.
- Azure Container Registry images are listed and scanned. The Azure connector lists each registry's admin-user, anonymous-pull and public-network settings (`azure_container_registry`) and its newest images as `container_image` assets, and the image sweep pulls them with a registry token minted from the connector. A registry that cannot be read says so in `images_listed` rather than reading as empty. See `docs/iam/acr-registry-permission.md`.
- `MALWARE_RULES_FILE` takes an offline rule file in a documented YARA subset (text, hex with wildcards and RE2 strings; `any/all/N of them`, `filesize`, `uintN(offset)`), matched in pure Go against image files and VM disk files. A match is a `yara:<rule>` malware hit carrying the file's SHA-256. A rule using anything outside the subset rejects the whole file with its line, and a file that cannot be used makes every scan incomplete.
- With `DISK_SCAN_CONTENTS=on` (chart `config.diskScanContents`), the opt-in agentless VM disk scan also walks the root filesystem for provider credentials and known-malware hashes, the way the image scan does. A credential becomes an `exposed_secret` node held by the VM and raises its score; four checks (`aws-ec2-disk-secret`, `azure-vm-disk-secret`, `aws-ec2-disk-malware`, `azure-vm-disk-malware`) report it. Only a rule, path and fingerprint are kept. A walk that hit a bound is stored incomplete and a disk not walked reads as unknown. Adds table `disk_scan_contents` and amends ADR 096. It also lists the npm, PyPI, RubyGems and Go packages on the disk (joined to the VM like OS packages) and matches files against an optional rule file.
- A repository that holds a working AWS access key pair now links to the user it unlocks: a secret scan of the harvested files finds a key id beside its secret, the id is matched to the live user's active keys, and a `key_exposed_in` edge (IAM user to repository) hands the user's blast radius to the repo's score. Only the public key id is kept, never the secret. IAM users now carry `access_key_ids`. An id with no secret beside it, or one not on a live active key, adds nothing.
- Pipeline files in a repository (`.gitlab-ci.yml`, `Jenkinsfile`, `.circleci/config.yml`) are scanned for hard-coded credentials (by the secret rule pack, fingerprints only), downloads piped into a shell, disabled TLS verification, privileged containers and unpinned job images. A value built from a variable is unknown and raises nothing.
- CloudFormation templates (and CDK synth output) in a repository are read by the IaC scanner: S3 buckets, EC2 security groups and RDS instances are judged by the same live checks as Terraform. An intrinsic function is an unknown value, and a property the projection does not model is unknown, not the default. Other resource types are not read yet.
- Artifact Registry Docker images that no workload runs yet are listed as `container_image` assets and scanned, as ECR images are. The secret rule pack gains fifteen provider formats (npm, PyPI, Google API key, SendGrid, Shopify, DigitalOcean, Terraform Cloud, Docker Hub, Databricks, Grafana, Postman, Linear, Anthropic, OpenAI project key, Azure storage connection string).
- ECR images that no workload runs yet are listed as `container_image` assets (newest 20 per repository, 500 per region) and scanned by the existing image-vulnerability sweep; an image that is also running stays one node.
- The scenario coverage matrix now also covers CloudGoat (31 scenarios) and Stratus Red Team (103 attack techniques), each with its own checkout env var for the completeness test.
- Compute Engine instance metadata (startup scripts included) is scanned for credentials (`gcp-gce-metadata-secret`), and `aws-iam-role-cross-account-no-external-id` flags a role another account can assume without `sts:ExternalId`. Credentials feed the same `exposed_secret` / `holds_secret` graph nodes.
- EC2 user data is scanned for credentials (`aws-ec2-userdata-secret`). Findings become `exposed_secret` nodes joined by `holds_secret`; the script and the values are never stored, and an unreadable instance is unknown, not clean.
- Plaintext credentials in a workload's configuration are now graph nodes: an `exposed_secret` asset (variable name and holder only, never the value) linked by a `holds_secret` edge, so the holder's risk score rises and the graph answers "which workloads carry a credential". Fed by Lambda, ECS task definitions, Cloud Run and Cloud Functions environment variables.

- Lambda environment secrets. The AWS collector reads each function's environment from the
  `ListFunctions` response it already makes and records only the names of variables that hold a
  credential in clear (`plaintext_secret_env`), using the rule the ECS checks use; values are never
  stored. New check `aws-lambda-env-plaintext-secret` grades a static AWS key High and any other
  password or token-named literal Medium. An environment AWS could not decrypt for the collector is
  unknown, never clean.

- Scenario coverage matrix for the CNAPPgoat test corpus (`internal/checks/goatcoverage`). Each of
  its 100 scenarios is mapped to the registry checks, or the non-check engine, judged to flag the flaw
  it plants, with what is missing where they do not. Tests fail when a cited check is renamed, and,
  with `CNAPPGOAT_SCENARIOS_DIR` set to a checkout, when an upstream scenario has no rule. The mapping is
  declared from reading the code; no scenario has been deployed against it.

- MCP OAuth hardening (ADR 106). An admin lists registered MCP clients and removes one, with every
  grant and token under it, in Settings → MCP (`GET /api/oauth/clients`,
  `DELETE /api/oauth/clients/{id}`). A client that never got a grant is deleted a day after it
  registered however many consents it opens; one that was granted is kept 120 days after its last
  grant, and a token request from a deleted client gets `invalid_client` so it registers again. Dead
  grants are swept. The registry and pending caps are counted under an advisory lock, and with
  `TRUSTED_PROXY_CIDRS` set one address (an IPv6 /64) registers at most 50 clients a day.
  `MCP_OAUTH_EXTRA_REDIRECT_SCHEMES` accepts more native-app redirect schemes. A
  redirect URI with a custom scheme must be reverse-DNS (`com.example.app:/cb`, now also hostless) or
  a known IDE's (`cursor`, `vscode`, `vscode-insiders`, `windsurf`, `claude`, `zed`), so `smb:`,
  `search-ms:`, `ms-msdt:` and other OS handlers are refused. The consent page shows the full redirect
  URI and warns about a native app's scheme, and is no longer told `evil://localhost` is loopback.
  Client names refuse bidi, zero-width, private-use and C1 characters, blank-looking names and piles of
  combining marks. Connected-client lists count only grants that can still authenticate. A disabled person's client can
  no longer refresh, and a grant ends 90 days after approval. A store failure during authorize is a
  server error, not `invalid_client`, and a failed replay lookup is logged at error.

- MCP clients connect with OAuth (ADR 106). Set `MCP_OAUTH_ISSUER` to Vulngraph's external URL and
  give a client only `https://<host>/api/mcp`: it discovers the authorization server from the 401
  (RFC 9728), registers itself (RFC 7591), and sends you to a consent page where you choose its role
  and optional tool and account limits. Its token works only on the MCP endpoint, lasts an hour and
  is renewed with a rotating refresh token; Settings → MCP lists connected clients and disconnects
  them.
- The MCP endpoint speaks MCP 2025-11-25 back to 2024-11-05: `initialize` negotiates the version,
  notifications get 202, `ping` answers, an unsupported `MCP-Protocol-Version` header is a 400, and
  `GET`/`DELETE` answer 405.
- Limit a key or an agent identity to some MCP tools (`allowed_tools`) and some cloud accounts
  (`allowed_accounts`), set at creation (ADR 105). A limited credential works only on `POST /api/mcp`.
  With an account limit the graph engine hides every other account's nodes from `run_cypher`
  (scans, lookups by id and edges, so counts, paths and aggregates leave them out), `search_assets`
  and `list_findings` read only the accounts, `get_asset_context` refuses other accounts' assets,
  proposals and their execution must run in one of the accounts, another agent's proposal is
  readable only when it runs in one of them, and the agent sees only work a person addressed to it.
  The worker confirms the accounts it applied on every graph answer. Every other tool refuses an account-limited credential. The API keys page takes
  both limits.
- Agents propose fixes, and carry out approved ones, through a queue (ADR 104). Over MCP an agent
  proposes a fix with `propose_fix`; a person approves, denies or asks for changes in **Decisions**;
  the decision reaches the agent's `get_agent_queue`; the agent revises with `revise_proposal`, asks
  other agents for a second opinion with `request_second_opinion` and `submit_review`, and runs an
  approved proposal once with `execute_proposal` before `AGENT_APPROVAL_TTL` (default 24 hours) runs
  out. The executor re-checks the person's approval before any cloud call. People hand investigations
  of a finding or an asset to agents in the same queue. New REST routes under `/api/agent/`.
  A proposal takes at most 5 open review requests, and a run cut off by a crash is recorded as
  `outcome_unknown` after an hour.
- Every execution now assumes the connector's execution role just in time for that change: on AWS
  with an inline session policy that allows only that action's calls on its one resource, for 15
  minutes, under a session name naming the action; GCP execution tokens live 10 minutes. An
  execution role that allowed more than the actions use no longer matters to a single run.
- Microsoft Defender for Cloud alerts are imported as `azure_defender` threat findings on the resource
  they name, read with the existing `Reader` role. A dismissed or resolved alert closes its finding, and
  so does one a complete listing no longer returns; a failed read closes nothing.
- Runtime events accept Sysdig Secure runtime policy events (Event Forwarder) and GuardDuty Runtime
  Monitoring findings delivered by EventBridge, beside Falco and Tetragon. A GuardDuty event that names
  only a workload attaches to it. Sysdig's severity is read on its own documented scale (High 0-3,
  Medium 4-5, Low 6, Info 7), whose top level is not critical, so a Sysdig event is never promoted to
  a runtime alert.
- Container drift: the image scan records each image's executable paths, and an exec a sensor reports
  of a path its container's image does not hold, or an exec from memory, is shown as a "Container drift"
  sample on the workload. Kubernetes container assets carry their image digest.
- The runtime events section, the REST response (`impact`) and the investigation (`runtime_impact`) show
  the images the sampled containers run, their open, critical, high and known-exploited findings, and the
  asset's internet exposure.
- `RUNTIME_EVENT_FINDINGS=critical` (default `off`, Helm `config.runtimeEventFindings`) turns a critical
  runtime sensor event into an alert-only finding and a `runtime_alert` notification, one per asset,
  sensor, rule and hour, with the key's provenance and an audit row. It is never scored, prioritised,
  adjudicated, suppressed or remediated ([ADR 103](docs/adr/103-runtime-events-as-alerts.md)).
- `IMAGE_CONTENT_SCAN=on` searches the files of every image layer, including files a later layer deletes, for provider credentials, and
  `IMAGE_MALWARE_SHA256_FILE` matches them against an offline malware hash list. Findings never carry a
  secret's value, and a scan that reaches a cap opens a coverage finding.
- 24 more worked graph questions in the Cypher catalogue: roles anyone can assume, people who federate into
  escalating or secret-reading roles, the second ring of assets, identities and k8s workloads 1–3 hops from
  the internet, exposure that was not measured, public, unencrypted or unread stores holding sensitive data,
  pods holding cluster-admin or a cloud role, Okta users' admin reach, internet-reachable workloads running
  KEV images, and exposed assets no repo declares. Each is tested on the graph engine against rows it must and
  must not return.
- IaC posture uses the live checks. Terraform resources are translated onto the asset types the
  cloud collectors produce and judged by the posture registry, so 235 checks across AWS, GCP and
  Azure settle a declaration and the finding carries the live check ID, the file and the line.
  Terraform is evaluated with variable defaults, auto-loaded `.tfvars`, local module inputs,
  locals and built-in functions. A check that needs a value known only after apply is counted
  unknown (`iac_checks_unknown` on the repository), never clean
  ([ADR 102](docs/adr/102-iac-posture-reuses-the-registry.md)).
- Kubernetes manifests get the workload and RBAC checks; Helm templates are reported as a
  coverage gap.
- Dockerfile checks: root user, `ADD` from a URL, unpinned base image, piping a download to a
  shell, disabled TLS verification and baked-in credentials.
- `PUT /api/iac/plan` judges a `terraform show -json` plan from CI and can fail the build
  (`fail_on`), with a new admin-minted `iac` API key scope ([guide](docs/iac-plan.md)).
- Finding detail and MCP `get_finding_context` link a live finding and the IaC finding of the
  same check through Terraform state ownership (`code_links`).
- Agents can read the graph schema and the worked Cypher examples. `GET /api/graph/schema` returns every label,
  property, relationship and example as JSON, or a short Markdown digest with `?format=digest`, with an `ETag`.
  The MCP tools `get_graph_schema` (one label in full with `label`) and `list_graph_examples`, the MCP resources
  `vulngraph://graph/schema`, `vulngraph://graph/schema.json` and `vulngraph://graph/examples`, and a chat
  `get_graph_schema` tool serve the same content, and [the graph schema reference](docs/graph-schema.md) is
  generated from it. The MCP server instructions now say to read the schema and validate a query before running it.
- The Graph page's Cypher examples are one catalogue, `internal/graphschema/examples.json`, shared with the API and
  MCP and checked against the schema in CI.
- `validate_cypher` checks a Cypher query against the read-only guard and the graph schema without running it,
  as an MCP tool, a chat tool and `POST /api/graph/cypher/validate`. It reports unknown labels, relationships and
  properties (with a did-you-mean), relationships that are not loaded or are used against their direction, an
  unescaped `` `Group` ``, the package labels Cypher cannot query, and flags compared to `true`/`false`. A query
  the engine refuses now reaches an MCP client as invalid params with the reason and those hints instead of
  "tool execution failed", a timeout says how long the limit is, chat `run_cypher` errors carry the hints, and a
  400 from `/api/graph/cypher` lists them as `violations`.
- The graph schema the NL→Cypher prompt, the chat assistant and the MCP and chat `run_cypher` tools describe is
  now generated from one registry, with every node property, its type and its meaning (flags are `= 1`, closed
  value sets such as `trust_entry` are listed). `run_cypher` no longer advertises `Package`, which it rejects,
  and now lists `` `Group` ``, `PermissionSet`, `DataClass` and `CloudAccount`. `graph-schema.json` gains node
  labels, properties and a fingerprint.
- Deeper Cloudflare coverage. An Access application now carries its policies in precedence order
  (decision and the kinds of selector in include, exclude and require; no selector values are stored),
  with three checks: `cloudflare-access-bypass-everyone`, `cloudflare-access-allow-everyone` and
  `cloudflare-access-no-policies`. A policy read that fails leaves the application unevaluated and the
  sync partial, and a selector kind the collector does not model leaves the check unknown. Cloudflare
  DNS records get the dangling-record checks Route 53 and Cloud DNS records have
  (`cloudflare-dns-cname-takeover-risk`, `cloudflare-dns-wildcard-cname-takeover-risk`). With
  `include_tunnels`, the connector inventories Cloudflare Tunnels with their status and public-hostname
  ingress rules, and links a DNS record that points at a tunnel to it; this needs an account-scoped
  Cloudflare Tunnel read permission ([connecting](docs/connecting.md#cloudflare-dns)).
- Optional federated agent sign-in ([ADR 100](docs/adr/100-federated-agent-sign-in.md)): with
  `AGENT_FEDERATION_ENABLED=true` an admin registers an agent identity (exact issuer, audience and
  subject, a read, write or admin scope, a maximum token life of up to an hour), and the workload
  exchanges its platform's OIDC token at `POST /api/auth/agent-token` for a short-lived `gpa_` access
  token that works wherever an API key does, over REST and MCP. The token acts as an API key does: it
  is capped at its owner's current role, refused on the session-only routes, and cannot approve a cloud
  action. Disabling or deleting the identity ends its tokens at once. Off by default; API keys are
  unaffected.
- Oracle Cloud posture checks mapped control by control to the CIS Oracle Cloud Infrastructure
  Foundations Benchmark 3.1.2: 44 checks across IAM policies, local-user MFA, API key, secret
  key and auth token age, security list and network security group exposure, the default security
  list, Compute instance metadata, Secure Boot and in-transit encryption, Events notification
  rules, subscriptions, flow and bucket write logs, Cloud Guard, Vault key rotation, customer-managed
  keys on buckets and volumes, bucket versioning, default tags and compartment structure. Event-rule
  controls match `*` anywhere in an event type, treat a rule with no event type as watching every
  event, accept the legacy IdP group mapping names, and check the Cloud Guard problem events in the
  Cloud Guard reporting region. IAM checks consider `use` grants on users and groups and require a
  where-clause that excludes the Administrators group, check password complexity, and flag every user
  with a console password and no MFA. The default security list check covers egress, flow logs count
  when set on the subnet or its VCN, and key rotation ages the key's current version. Each Events
  control has its own check, a rule must carry no condition besides the event type and send to a topic
  with an active subscription (unknown when subscriptions were not read), and keys are listed in every
  compartment of the vault's region. Volumes, file systems, subnets, security lists, network security
  groups and Vault keys retire when Oracle lists them terminated or deleted, and Oracle Cloud
  evidence appears in the compliance view. The
  collector now also reads block and boot volumes, file systems, subnets, security lists, network
  security groups, Vault keys, service logs, and, with tenancy discovery, IAM users and policies and
  tenancy settings. A denied read leaves its setting unknown and the sync partial, never compliant. The
  extra read-only grants are in [connecting](docs/connecting.md#oracle-cloud-infrastructure) and the
  mapping, with the controls still without a check, is in [posture check coverage](docs/cspm-coverage.md).
- `investigate_resource` on a Kubernetes workload (Deployment, StatefulSet, DaemonSet, Job) returns a
  `workload` section: its internet exposure (`confirmed`, `possible` or `none`, with the routes and their
  tier, read from the edges on the workload, its pods and the ingresses and services leading to it; not
  measured when a read was cut short), its pods (`pods_total`, `pods_truncated`), and the findings on its
  images' packages (a lower bound when pods or the reach were cut); its blast radius is what its pods reach, including their service
  account's permissions. Before, a workload's own row had no outgoing edges, so its blast radius read as a
  known zero. The assistant's guidance for a runtime signal uses these to say what the graph adds for the
  workload, and recommends marking a rule expected only when a confirmed note or history explains it and
  no other signal on the workload in the window makes a benign reading doubtful.
- Runtime events from sensors you already run. A `runtime_events` API key scope (admin-only,
  refused everywhere else) lets a forwarder POST Falco alerts or Tetragon events, as one object,
  an array or newline-delimited JSON, to `POST /api/runtime-events/{cluster}`. Each event attaches
  by exact id to its owner workload, else its pod, else (host-level) the cluster; one that finds no
  asset is stored as unmatched. At most 256 samples are kept per workload, sensor and hour for 7 days.
  Kubernetes asset pages show them, `investigate_resource` returns them as `runtime_events` and
  `runtime_events_known`, and the API has `GET /api/assets/{id}/runtime-events` and an admin
  `GET /api/runtime-events/unmatched`. They are context only and never change a score, a decision
  or a suppression ([runtime events](docs/runtime-events.md)). Rules are ordered by severity
  (emergency down to debug, no severity last), then by last seen, in the page, the API, the
  investigation and the chat. A Tetragon probe event's message says what the probe saw, such as
  `tcp_connect daddr=203.0.113.9 dport=80`. The page shows the first three rules with a "Show all"
  button. Each rule is a card with a severity accent and badge, what happened in words (a Tetragon
  connection or file probe, a Falco message without its time and priority prefix), the command line,
  pod, container, image and node chips, last seen, and a strip of the hours it was active over the
  7 days (`active_hour_starts` in the asset's `runtime-events` response). A "Details" button lists
  every field of the sample and the raw message. The header counts rules by severity.
- Runtime signals: "seen before", "mark as expected" and "Ask AI". Each rule on a workload's
  Runtime events section says on how many of the last 7 days it was seen (`active_days`) and when it
  was first seen. An admin can mark a rule expected for one workload with a reason and an expiry
  (`PUT`, `POST .../confirm` and `DELETE /api/assets/{id}/runtime-events/expected`); a mark from an API
  key or the MCP `mark_runtime_event_expected` tool is stored proposed for a person to confirm. Confirmed,
  unexpired marks sort last and are carried, with `expectations_known`, in the response, the
  investigation and the chat. Marks never hide events or change a score. "Ask AI" on a card opens the
  chat about that signal, and the assistant is told how to report one.
- Notes: short free-text context on an asset or a finding, such as "this bucket is public on
  purpose". Every note expires (at most 365 days; an agent's at most 30), a subject holds at most
  20, and an agent's note is stored proposed and shown as unconfirmed until an admin confirms it.
  Notes appear in the asset investigation (`notes`, `notes_known`) and the finding context, in
  the API (`/api/notes`) and to the assistants. They never change a score, a decision or a
  suppression. The MCP `add_note` tool records a proposed note; the chat cannot write notes.
  The asset and finding pages show a Notes section, with add, confirm and delete for admins.
- The investigation chat can `investigate_resource` (the asset, its 25 highest-scoring findings as
  compact rows with the number of findings read, a lower bound when `findings_count_at_least` is true, and the blast radius as id, name, type and risk score),
  `search_assets` and `get_finding_context`, and `list_findings` takes a `resource_id` and
  returns compact rows.
- Each chat turn starts with an estate overview (open findings, graph readiness, connectors,
  the last day's changes, suppressions); a section that could not be read is shown as not
  measured, never as zero. MCP serves it as `get_estate_overview`.
- `list_findings` and `investigate_resource` in the chat and over MCP carry each finding's
  suppression state (suppressed, exception expired, or not known), and `get_finding_context`
  carries the finding's own, so a silenced finding is not reported as an open problem.
- The Anthropic backend caches the conversation prefix across the steps of a chat tool loop.

### Changed
- The CNAPPgoat coverage matrix is re-graded against the current code: container scenarios on VMs move from missing to partial (opt-in disk scan, Docker only, registry-pulled images only), host-miner and container-miner scenarios to partial (a configured hash list and rule file, not a shipped signature set), and vulnerable-container scenarios on managed workloads to covered now that registry-only images are scanned. Now 29 covered, 16 partial and 2 missing of 47 rules, from 28, 9 and 10. The grades are read from the code, not proven by deploying the scenarios.

- Graph: a query that binds more than 10,000 variables and projected items is refused (400): `WITH *`
  repeats every variable in scope, so a 64 KiB query could build a plan of several gigabytes. The plan
  cache leaves out plans wider than 1,000 slots and holds at most about 64 MB of estimated plan size
  as well as 1,024 plans.
- Cypher API and MCP: a query over 64 KiB is refused before any lexing by `POST /api/graph/cypher`,
  `POST /api/graph/cypher/validate`, MCP `run_cypher` and `validate_cypher` and the worker's graph RPC.
- Cypher API: a valid query that fills its memory pool or result cap, or nests a value deeper than 64
  levels, gets a 422 with the engine's reason instead of a 500 "graph cypher failed", over the worker
  RPC too; MCP `run_cypher` says which limit was hit. Internal engine errors are still a 500.
- Graph: caller-supplied Cypher (API, NL-to-Cypher, MCP, saved queries, chat) has its own memory pool,
  half of `GRAPH_MEMORY_MB`, apart from internal graph reads, so a user query that fills it can no
  longer make blast-radius walks or named queries fail with "buffer pool is full".
- Graph: Cypher is refused with a 400 when it is over 64 KiB, has more than 50,000 syntax nodes or has
  more than 256 nodes and relationships across its patterns, and a query that builds a value nested
  deeper than 64 levels fails. Shipped queries stay far below every limit.
- Saved queries: a run the former graph engine recorded with its "multi-hop results may be incomplete"
  warning reads as `ok`, with no error.
- The worker's replacement-graph headroom check uses the served graph's measured size, scaled by the
  incoming asset and edge rows; `GRAPH_MEMORY_MB` is used only before the first graph is built.
- **Breaking:** the in-memory graph runs on a native Go engine ([ADR 101](docs/adr/101-native-graph-engine.md)),
  which replaces LadybugDB. The binary is built with `CGO_ENABLED=0` and ships no native library. The
  graph is Go heap, so the worker's derived `GOMEMLIMIT` no longer subtracts `GRAPH_MEMORY_MB`. On the
  first start the PVC snapshot is rejected (its schema version is now the registry fingerprint) and the
  graph is rebuilt from ClickHouse once. Renamed, with no fallback to the old names:
  - environment: `LADYBUG_INTERNAL_PORT` → `GRAPH_RPC_PORT`, `LADYBUG_BUFFER_MB` → `GRAPH_MEMORY_MB`,
    `LADYBUG_POOL_SIZE` → `GRAPH_POOL_SIZE`, `LADYBUG_SNAPSHOT_PATH` → `GRAPH_SNAPSHOT_PATH`,
    `LADYBUG_RPC_URL` → `GRAPH_RPC_URL`, `LADYBUG_RPC_SECRET` → `GRAPH_RPC_SECRET`,
    `LADYBUG_RPC_INSECURE` → `GRAPH_RPC_INSECURE`, `LADYBUG_HEALTH_URL` → `GRAPH_HEALTH_URL`;
    the RPC header `X-Ladybug-Auth` → `X-Graph-RPC-Auth`;
  - metrics `graph_ladybug_*` → `graph_engine_*`, and alerts `GraphLadybug*` → `GraphEngine*`; update
    dashboards and silences;
  - the River job kind `ladybug_rebuild` → `graph_rebuild`. A `ladybug_rebuild` job still queued at the
    upgrade fails as an unknown kind; the next correlate sweep enqueues its replacement;
  - the alert-context `risk_score_source` value `ladybug` → `graph`;
  - Helm values `ladybug` → `graphEngine`, `ladybug.bufferPoolMB` → `graphEngine.memoryMB` and
    `secret.ladybugRpcSecret` → `secret.graphRpcSecret`; `ladybug.engine` and `worker.mallocArenaMax`
    are removed. A values file that still sets any of them, or `serveLadybug`, fails the render and
    names the replacement. When `secret.graphRpcSecret` is unset, the chart derives the
    RPC secret from a new label, so it changes once on upgrade; serve and worker roll together, and
    until both have restarted graph views answer from ClickHouse;
  - Helm objects: the Secret data key `ladybug-rpc-secret` → `graph-rpc-secret` (now named by
    `secret.graphRpcSecretKey`), the Services `graph-ladybug-internal` → `graph-engine-internal` and
    `graph-ladybug-status` → `graph-engine-status`, the worker's container port `ladybug-rpc` →
    `graph-rpc`, and the snapshot PVC `graph-ladybug` → `graph-engine`, mounted at `/data/graph`
    (was `/data/ladybug`).

  Upgrading:
  - With `secret.create=false` (External Secrets, Sealed Secrets, a Secret you create yourself), serve
    and the worker read the RPC secret from the key `graph-rpc-secret`. Before upgrading, add that key to
    your Secret, or set `secret.graphRpcSecretKey=ladybug-rpc-secret` to keep reading the old one.
    Otherwise both pods fail to start with `CreateContainerConfigError`.
  - Move each renamed value before upgrading; the render fails until you do. A `ladybug.storageClass`
    moves to `graphEngine.storageClass`: the `graph-engine` claim is new, so pinning its class is safe on
    this upgrade (it is immutable only once the claim is bound).
  - `helm upgrade` deletes the `graph-ladybug` and `graph-serve-ladybug` claims, which are no longer in
    the release, and creates `graph-engine`; the graph is rebuilt from ClickHouse on the first start in
    any case. A GitOps tool that does not prune leaves the old claims behind: delete them yourself.
  - Point anything outside the chart that names the old Services or port at the new names: your own
    NetworkPolicies, ServiceMonitors or PodMonitors, mesh policies. The chart's NetworkPolicies select
    pods and port 8090 and need nothing.
  - Docker Compose: on the next `docker compose up` the init service adds `GRAPH_RPC_SECRET` to the
    generated secrets of an existing stack, keeping the rest. A `LADYBUG_RPC_SECRET` set in `app.env`
    has no effect: rename it to `GRAPH_RPC_SECRET`. The snapshot volume is now `vulngraph_graph-data`;
    remove the old one with `docker volume rm vulngraph_ladybug`.

- A saved-query detection now hashes every list in a result row as a set, a `collect()` of names or
  ids included, not only lists of nodes and relationships. The order such a list came back in was the
  graph engine's hash-table order and could change on a rebuild. After upgrading, a detection whose
  query returns a scalar `collect()` may alert once, on either graph engine, and is then stable.
- `POST /api/mcp` accepts request bodies up to 4 MiB plus 64 KiB (was 1 MiB), so
  `submit_package_inventory` takes the same inventory size as the REST routes. The larger cap applies to
  every MCP tool call.
- Chat now writes its conversation to the provider's prompt cache, so recorded chat spend
  includes cache writes. A price entry without `cache_write` charges them at twice the input
  price; set `cache_write` in `LLM_PRICES` from your provider's price list to keep the
  estimate accurate.
- GuardDuty keeps detections with unidentified resources separate by provider event. EKS pod
  container detections use the cluster ARN. Legacy grouped findings can coexist until a
  complete connector and region listing reconciles them.

- Only NIST SP 800-53 Rev. 5 ships as a built-in requirement framework. The HIPAA, ISO/IEC
  27001, PCI DSS and SOC 2 mappings moved to `docs/frameworks` as examples to copy. Breaking:
  those four frameworks no longer appear in the Framework requirements section unless you load them.
- Add `FRAMEWORKS_DIR` (Helm: `config.frameworksConfigMap`): load your own requirement
  frameworks from a directory. A file that does not parse, maps a control that does not exist
  or reuses a framework id stops `serve` at startup, naming the file. The framework API
  and that section show each framework's source.
- Breaking: running a decision's fix (`POST /api/decisions/{id}/execution/run`) and releasing a
  stalled run (`.../execution/mark-failed`) take a signed-in session. An API key or agent access
  token gets 403, including as the second admin of another admin's request
  ([ADR 087](docs/adr/087-no-autonomous-remediation.md#second-admin-is-a-signed-in-person)).
- Breaking: creating, changing or deleting an alert channel (`POST /api/alerts/channels`,
  `PUT`/`DELETE /api/alerts/channels/{id}`) takes a signed-in session; an API key or agent access
  token gets 403, so a key cannot mute alerting or register a webhook that outlives it. Sending a
  test message still works with an admin key.
- Breaking: creating a connector (`POST /api/connectors`) takes a signed-in session; an API key or
  agent access token gets 403. `graph bootstrap` needs an admin's session token in
  `GRAPH_ADMIN_TOKEN` (`graph user token`), not an API key.
- The Helm chart's derived disk-scan envelope key (no `secret.diskScanEnvelopeKey` set) is now
  the full SHA-256 digest, 64 hex characters, which `DISK_SCAN_ENVELOPE_KEY` accepts alongside
  base64. It was 32 hex characters, so it held 128 bits instead of 256. The value changes on
  upgrade: nothing durable is sealed under it, but volume jobs queued under the old key
  before the worker and scanner restart record a read error and the next hourly plan reads
  those volumes again. A key you set yourself is unchanged.
- The bundled ClickHouse's TLS can check the server certificate: `clickhouse.tlsVerify` mounts
  the `clickhouse.tlsSecret`'s `ca.crt` into the graph pods and names it in the DSN's new
  `ca_file` parameter, in place of `skip_verify=true`. A ClickHouse DSN takes
  `ca_file=<path>` to check the certificate against that CA bundle. The hardened overlay turns
  it on and `hardened: true` refuses to render without it, so a hardened install whose
  ClickHouse Secret has no `ca.crt` must add one before upgrading.

- Kubernetes container assets now carry `image_digest`, which changes each container asset's content
  hash once. The first sync after upgrading records every container as changed (one sync's worth of
  asset change-log rows) and triggers one full graph rebuild; later syncs are unchanged.
- Runtime alerts and the overview: open alert-only runtime findings are counted apart
  (`runtime_alerts` on `GET /api/findings/summary` and in the alert context), not in the open
  finding totals or severity counts.

### Removed

- **Breaking (API):** the former engine's multi-hop completeness warning, which the native engine never
  set: `multi_hop_may_be_incomplete` and `oversized_node_tables` (and the `OversizedNodeTable` schema)
  on `GET /api/graph/status` and `GET /api/graph/stats`; `multi_hop_may_be_incomplete` on Cypher,
  named-query and NL-to-Cypher results; the `incomplete` value of a saved query's
  `last_attempt_status` (now `ok`, `truncated` or `failed`; a stored run that recorded the warning reads
  as `failed` until the query runs again); the same fields in the MCP `get_graph_stats` and `run_cypher`
  tools, the chat `run_cypher` tool and the overview; and the Explore banners.
- The serve-pod graph replica (`SERVE_LADYBUG_ENABLED`, `SERVE_LADYBUG_BUFFER_MB`,
  `SERVE_LADYBUG_SNAPSHOT_PATH`, Helm `serveLadybug`): serve reads the graph over the worker RPC, with
  the ClickHouse fallback for graph views. Also removed: `GRAPH_ENGINE`, `LADYBUG_LOAD_THREADS`,
  `LADYBUG_QUERY_THREADS`, `LADYBUG_COPY_TMPDIR`, the `graph_ladybug_node_group_rows` and
  `graph_ladybug_multihop_may_be_incomplete` gauges and the `GraphLadybugMultiHopMayBeIncomplete` alert,
  which described the former engine. Setting a removed variable has no effect.
- Nuclei active scanning, the template editor and template APIs, scan profiles and schedules, the
  generic scan-import API and the MCP `start_profile_scan` tool
  ([ADR 097](docs/adr/097-retire-external-scanning.md)). The removed endpoints answer 404.
  The application no longer reads `NUCLEI_*` or `SCAN_ALLOW_INTERNAL_TARGETS`, so setting them has
  no effect (a `hardened: true` chart still refuses to render with the latter set).
  Migration 7 disables saved profiles and cancels unfinished external-scan jobs; existing Nuclei
  findings, past runs and audit records stay readable as history.

### Fixed

- Agent proposals (ADR 104, ADR 087 amended 2026-12-12): an admin who has not held admin for the
  minimum age can no longer approve one, and the executor measures the approver's tenure as of the
  approval too, so a too-new approval no longer comes to count by waiting. An approval is void once
  any other execution, through any connector, touches the same resource after the proposal (an
  approved `ec2_start` cannot undo a later containment), and a destructive change's approval counts
  for at most one hour, which the executor enforces too. The plan an
  agent proposes now ends with the account the change runs in and the approval binds it, so an
  execution role repointed at another account is refused; proposals still pending from before the
  upgrade must be revised. An account-limited agent no longer sees or claims a review of a change
  outside its accounts. Releasing a work item and the sweep's `outcome_unknown` now write audit
  rows. An account-limited `list_findings` checks each live asset's latest account.

- Cypher on the native graph engine: `RETURN DISTINCT c.id, count(*)` (and `WITH DISTINCT … count(*)`,
  `sum`, `collect`, with chains, comma patterns or a variable-length walk) counted too few rows, because
  DISTINCT was taken to mean the rows' multiplicity did not matter; DISTINCT applies after aggregation,
  so only MIN, MAX and DISTINCT aggregates allow it. A variable read only inside a lambda, a named
  argument or a label check is now counted as read, so its rows are not merged and a walk it reads keeps
  its value (`list_transform([1], x -> size(rels(r)))` was NULL). `abs` of the smallest INT32 is an
  overflow instead of a wrapped value. A DOUBLE or FLOAT cast to UINT64 or INT128 is range-checked
  against the target itself (`CAST(1e19 AS UINT64)` no longer overflows), and an overflow names the
  cast's target type. `list_sum` and `list_product` of a FLOAT list compute in FLOAT instead of
  rounding each element to an integer.
- `GET /api/saved-queries/{id}/runs` gives each run's `status` (ok, truncated or failed), and an ok run
  carries no `error`: a run the former engine recorded with its multi-hop warning read as an error.
- Cypher on the native graph engine: under a projection that does not count rows (DISTINCT, or only
  DISTINCT, MIN or MAX aggregates), a partial match equal to an earlier one on every variable still to be
  read is skipped, chains run their fixed hops before a variable-length walk, and a walk's endpoints are
  swept once per start node. A chain with an unread middle no longer joins every prefix row with every
  walk endpoint: the DataClass chain in `TestNativeVarLengthChainsStayFast` drops from about 2 s to 0.6 s.
- A Cypher `TIMESTAMP` value comes back in UTC from the native graph engine, whatever the host's time
  zone: it was returned in the process's local zone, so the same query encoded differently on two hosts.
- Cypher on the native graph engine: a DOUBLE or FLOAT passed where a function takes an integer was read as
  0 (`lpad(s, 5.0, p)` was empty, `range(1.0, 3.0)` was `[0]`, `factorial(5.0)` was 1, slices with DOUBLE
  bounds were empty), and `list_position` cast its needle to the list's element type, so
  `list_position([0,1,2], 2.0)` was 1. Such a value is now rounded as `CAST` rounds it, a value outside the
  target type is an overflow error instead of a wrapped number (`CAST(1e30 AS INT64)` was INT64_MIN), and
  `INT64_MIN / -1` and `abs(INT64_MIN)` are overflows.
- Container drift on merged-`/usr` images (Debian 12, Fedora): `/bin`, `/sbin`, `/lib` and `/lib64` are
  symlinks there, and were read as directory symlinks, so no exec under `/bin`, `/usr/bin` or the library
  directories was ever drift. They are now checked by their `/usr` twin.
- The runtime alert sweep skips alerts already delivered and sends at most 1,000 a run, instead of
  failing every run once a day raised more than 10,000 alert-only findings.
- Image content scan: files a later layer deletes or replaces spend their own budget, so a deleted
  build tree can no longer stop the scan before the base layers; a known-malware file a later layer
  deletes says so like a secret does.
- The GuardDuty listing-unread finding names each region's AWS error code and status (no request id,
  so it does not change every sweep), keeps a region denied to the connector as such, and is closed
  only by a sweep that read at least one listing. A timed-out SCC fetch now opens its finding too.
- Image content scan: hits on files a later layer deletes have their own cap, so they can no longer
  hide a live secret, and an incomplete scan names every reason it stopped.
- The runtime alert sweep resumes where the last one stopped and wraps round, so alerts that keep
  failing cannot starve the rest, and bounds its read to one minute.
- A GuardDuty or SCC listing that fails or is capped opens a coverage finding
  (`aws-guardduty-listing-unread` on the account, `gcp-scc-listing-unread`), so threats it leaves open,
  those on deleted resources included, are visibly unreconciled. `aws_guardduty`, `gcp_scc` and
  `azure_defender` no longer feed `GraphFindingSourceDark`: a quiet detector is not a dark source, and a
  broken read has its own finding.
- A GuardDuty EKS runtime finding now attaches to the Kubernetes connector's pod when exactly one
  collected cluster states the EKS cluster's OIDC issuer and the pod is live. Before, its ARN-keyed id
  matched no asset.
- The graph's `public` and `public_tier` agree: `public` is 1 exactly when the tier is possible (1) or confirmed
  (2). A confirmed or possible grade now stands without a `public` flag, so a DynamoDB table, Backup vault or
  other resource with a public resource policy, an MSK cluster with public brokers and a public EKS or GKE
  endpoint read public where they read 0. GCS buckets, GCP images and disk snapshots, EBS and RDS snapshots and
  AMIs now record `public_access` (confirmed or none) beside `public`, so a bucket with an `allUsers` or
  `allAuthenticatedUsers` binding grades 2, not 1. A DynamoDB table or Backup vault whose resource policy could
  not be read, an EBS or RDS snapshot whose share attribute could not be read, and an EKS cluster whose public
  endpoint's allowlist came back empty record `public_access=unknown` (tier 3) instead of reading as not public.
  The DSPM summary, its public lenses and the worklist count from these columns, so their counts can change. The
  schema notes said a publicly accessible database is tier 2; it is 1.
- Every resource-policy public check (DynamoDB, Backup, EFS, EventBridge, KMS, SQS, SNS, ECR, Secrets Manager
  and Lambda) and `gcp-cloudsql-public-ip` now stay unevaluated on `public_access=unknown`. The EFS,
  EventBridge, KMS, SQS, SNS, ECR and Secrets Manager collectors already recorded it for a policy they could not
  decode, and a Cloud SQL instance returned without its IP configuration recorded it beside `public=false`;
  those checks read both as clean, so the finding closed. It no longer does, and compliance evidence now keeps
  every key a check's evaluability hooks read, so the controls those checks map to report unknown rather than
  evaluated for such assets.
- Compliance evidence agreed with the check runner only for keys a check's `Violates` reads. The ELBv2 FIPS and
  PQC listener checks, the CloudFront PQC check and `gcp-cloudrun-unauthenticated` decided evaluability in
  special cases the derivation could not see; they now declare it as hooks with derived keys, unchanged in
  behaviour. A Cloud Run service with public ingress and an unread invoker binding now reads unknown in
  compliance, as it already did for the finding. The key derivation marks a hook it cannot follow (a metadata
  alias, the map passed to a helper, a method on the asset, a range over metadata) as unanalysable, and CI
  fails on one, instead of deriving a short key set.
- One-time costs after upgrading: the changed logic of those 15 checks changes the check registry fingerprint,
  so each connector runs one full-asset check backfill; the new `public_access` keys change the metadata hash of
  every snapshot, AMI, GCS bucket and GCP image, and of every EKS cluster that gains `public_access=unknown`, so
  those assets are rewritten once; and private snapshots, AMIs, buckets and images, now graded `none`, join the
  stale-exposure probes (more ClickHouse batches per sweep, bounded).
- Go 1.26.12 and `golang.org/x/net` v0.64.0 (with `golang.org/x/crypto` v0.60.0), for
  GO-2026-7037, GO-2026-7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` and
  `x/net`.
- The graph's `toxic_combo` flag is set again. It required internet exposure and a privilege-escalation
  finding on the same node, but privilege-escalation findings sit on the identity and identities are
  never internet-exposed, so the flag was 0 everywhere and `MATCH (a:Asset {toxic_combo: 1})` returned
  nothing. It is now 1 on a workload (Asset or K8sWorkload) within 2 hops of the internet
  (`internet_hops` 0-2) that executes as an identity with `privesc_count > 0`, through `ExecutesAs`,
  `HasRole`, `ExecutesAsK8sWorkload`, or a pod's ServiceAccount. That covers a pod behind ingress and service, and an ECS service behind its load
  balancer. The flag is never set on an identity. 0 means not observed or not reachable within 2 hops,
  including nodes whose reach was not measured. The bound is on the workload: the enrichment
  `toxic_combo` factor bounds the identity at 2 hops (so the workload at 1), so the flag can mark a pod
  behind ingress and service whose role's finding the factor does not floor. Finding scores are
  unchanged: the factor does not read the flag. Where the attack-path view can traverse the chain, it
  now ends such a path at the identity the workload runs as rather than at the workload.
- IaC findings now resolve when the code is fixed: a complete scan of the finding's source
  (Terraform, manifests or Dockerfiles) in the repository that no longer raises it closes it. A
  truncated or partial scan, or a check that went unknown, closes nothing. Findings of the
  retired Terraform rules (security group, RDS, EBS, KMS, IAM), and module resources recorded
  under the old address-only ID, close as `provider_closed`.
- The Terraform sandbox sizes its children from the worker's memory limit (20% of it, or
  `worker.iacSandboxMemoryMiB`), so a child at its ceiling can no longer push the container into an
  OOM kill, and the worker's own Go budget leaves room for it. The child starts with only its
  limits in its environment. A failed scan is retried per module directory, so one bad file leaves
  out only its module, and its `iac_checks_*` counts are no longer published as zero. The pre-parse
  nesting scan skips strings, comments and heredocs and counts template directives, conditionals,
  operator and splat chains. Override files merge module inputs and treat `dynamic "X"` as an X
  block.
- A failed Terraform child no longer caches the failure under the tree SHA, so the next sync scans
  again; the per-directory retry reads every variable as unknown (a module's defaults are not its
  caller's inputs) and is skipped once the sync is cancelled. The sandbox's memory is held back
  from the worker's Go budget as its own reserve and never past what keeps `GOMEMLIMIT` applied,
  and each child's `RLIMIT_DATA` sits a quarter (at least 256 MiB) above its budget. The nesting
  scan reads hyphenated names and heredoc IDs as HCL does, counts each operator precedence class on
  its own, and carries operators into the brackets they enclose. A Terraform failure no longer
  hides the manifests' counts: each source publishes its own (`iac_<source>_checks_*`). JSON
  variable strings are literal, as Terraform reads them.
- Terraform is now parsed and evaluated in a sandboxed child process with CPU, memory, stack and
  time limits, so input that crashes the HCL parser (deep nesting overflowed its stack and took the
  worker down) or exhausts memory ends only the child. A failed or capped scan (more than 4 MiB of
  Terraform per repository, a file nested more than 256 levels) is partial, closes nothing and
  raises an `iac-terraform-scan-incomplete` finding naming the reason
  ([ADR 102](docs/adr/102-iac-posture-reuses-the-registry.md)).
- Terraform evaluation applies variable `type` constraints (with `optional()` defaults), merges
  `override.tf` and `*_override.tf`, reads `*.tfvars.json`, and reports `*.tf.json` as unread, so
  none of them gives a wrong decided value. `var["x"]` and `(var).x` are charged like `var.x`, a
  number past about 10^10000 is unknown, a fraction where an integer is expected is unknown rather
  than truncated, and only `"true"`/`"false"` convert to a bool.
- `PUT /api/iac/plan` lets one API key hold at most two of the four plan body buffers.
- Terraform functions get their arguments converted to their parameter types again (a regression in
  the evaluation budget broke `sort`, `distinct`, `compact`, `zipmap`, `upper(5)` and similar, and
  `try` then decided on its fallback). `try` now takes its first expression or is unknown, never a
  fallback, and `can` is true or unknown; both nest at most two deep. No tuple, object or value holds
  more than 1,000 elements: anything larger is unknown, and so is what reads it. `index` is no longer
  offered (cty's function of that name is the `collection[key]` operator, not Terraform's).
- The bespoke Terraform rules convert `"true"`/`"false"` strings to bools and numbers or bools to
  strings, as Terraform does, and are undecided on any other kind.
- Terraform evaluation charges every built-in function call, nested calls included, to the per-scan
  budget: nested `jsonencode` could allocate gigabytes from a few hundred bytes, and `distinct` or a
  large literal converted to a list cost minutes per attribute. Expressions nest at most 64 nodes and
  16 calls deep. A scan that spends its budget is partial, so its Terraform findings stay open.
- The bespoke Terraform rules (public ACL, public access block, instance public IP) report an
  unresolved attribute as undecided, so `acl = var.acl` no longer closes a public-ACL finding as
  fixed.
- `PUT /api/iac/plan` reads and bounds the body before taking one of its three plan slots, so a slow
  sender cannot hold a slot, and holds at most four bodies in memory at once across all keys. Kustomize directories are recognised by `kustomization.yaml` or
  `kustomization.yml`; an extensionless `Kustomization` file is not read.
- A disabled user signing in through oauth2-proxy gets 403 `account disabled`, as on the IAP and
  Okta paths, instead of a 401 that sent the browser back through the proxy sign-in.
- Workload-token exchange (`POST /api/auth/agent-token`) refuses a token whose header names a `typ`
  other than `JWT` or `JOSE` (RFC 8725 section 3.11), such as an `at+jwt` access token the issuer
  signs with the same keys. Tokens with no `typ`, as Kubernetes service-account tokens are, still pass.
- oauth2-proxy ID-token verification applies the issuer's https rule (plain http only for loopback)
  to the `jwks_uri` discovery names and to every redirect while fetching discovery and keys, so an
  https URL redirecting to plain http is refused. Workload-token key fetches refuse a redirect off
  https whichever HTTP client the verifier is given.
- oauth2-proxy with ID-token verification checks the email domain, the Google `hd` claim and
  `OIDC_REQUIRED_GROUPS` against the token on every request, not only when a session starts. A user
  the token no longer shows as admitted has the session ended (an `auth.logout` row with reason
  `proxy_access_revoked`) and gets the refusal a fresh sign-in would.
- The per-user LLM budgets count spend whose ledger write failed, as the global budget already did, so
  a failing ledger no longer lets one user spend past their daily or monthly cap.
- Package inventory: a key's request budget (120 a minute) is checked before the body is decoded, and
  the per-asset budget is charged only on the asset the identifier resolved to, so varying `asset_id`
  no longer buys fresh buckets. Refused submissions write at most three audit rows a minute per caller
  and reason, so a viewer repeating a refused request cannot flood `audit_events`.
- Notes: agent-written notes are capped at 5000 unexpired across every subject (409 beyond), so a
  key cannot spread notes over any number of subject ids, and a daily worker job (`note_purge`)
  deletes expired notes.
- Alert channels: an update carrying the other type's secret (`webhook_url` on a Slack channel) is
  refused with 400 instead of replacing the stored secret; a test send that fails before delivery
  answers a generic 500 instead of echoing the internal error; and a webhook blocked as an internal
  address no longer names the resolved address in `last_error`.
- The chart's bundled Postgres and ClickHouse pods no longer mount a Kubernetes service-account token.
  They never call the Kubernetes API; the worker is now the only chart workload that mounts one.
- Disk scanning resolves a symlink to `/` to the image root. It resolved to the directory holding the
  link, so `etc/link -> /` read as `etc`. A symlink with an empty target now reads as absent.
- Terraform scanning never evaluates `for` expressions. Nested literal `for` expressions expand
  exponentially, so a few hundred bytes in a repository's `.tf` could keep the scan busy for hours. An
  attribute containing one is left unknown, as one that references a variable already is, and no check
  raises an issue on it.
- Container image scans decode zstd layers with a 64 MiB window cap and one decoder goroutine. The
  registry library's default decoder accepted the 512 MiB maximum, which a layer's frame header alone
  could make the scanner allocate. A layer declaring a larger window is reported as unreadable and the
  scan as incomplete.
- Container image scans cap the tar entries and language packages one image walk holds. Only the bytes
  kept were capped, so an image of millions of empty entries or empty gemspecs could grow the walk
  without bound inside the stream cap. Past the entry cap the walk stops and the scan is reported
  incomplete; past the package cap the remaining language packages are reported as a language gap.
- An incremental Azure disk scan revokes the read access it took on the previous snapshot. Comparing two
  snapshots grants read access on both, and only the snapshot being scanned was revoked, leaving the
  base snapshot's one-hour read SAS live.
- Disk scanning never opens an existing snapshot larger than the volume cap. The cap was checked only
  before creating a snapshot, so a listed snapshot of an oversize volume was opened, and opening an EBS
  snapshot lists every block. Such a snapshot is now recorded as the `over_cap` gap.
- Terraform state values that are not cloud identifiers are no longer stored. The state ingest kept
  every declared resource's state `id` as `target_id` on its `declared_tf_resource` row, and for
  `random_string`, `random_id`, `random_integer`, `random_uuid` and `random_pet` that id is the
  generated value itself, so a generated password or suffix could be stored and read by any signed-in
  user through `GET /api/assets/{id}`, the chat `get_asset` tool or the MCP `get_asset_context` tool.
  The id is now kept only for the Terraform types whose id names a cloud resource Vulngraph joins to,
  and IaC declaration rows read as not found through those paths. ClickHouse migration 00008 deletes
  every `declared_tf_resource` row that carries a `target_id`, and the `meta:target_id` change-log
  entries of those rows; the next GitHub sync rebuilds the rows that still belong. If you read Terraform
  state with an earlier build, treat any generated value in it as exposed to your signed-in users and
  rotate it.
- GCP and Azure executor actions stay inside their connector's project and subscription. A
  `project` or `subscription_id` that differs from the connector's is refused, and
  `gcp_sa_key_disable` takes a bare key id (built into the full name in the connector's project) or
  a full key name in that project and on the requested service account.
- Expected marks: confirm, dismiss and clear name the mark's revision and are refused with 409 if it
  changed since it was read. Marks carry their own asset id, and a pod's page sets new marks on its
  workload. An agent may suggest a mark only for a rule that has events on the asset, and not for a
  pod that belongs to a workload. An asset holds at most 200 marks.
- A runtime rule shows and sorts by its highest severity in the window. A probe card states only
  typed destination and path fields, so text inside an argument cannot pose as one. A delayed event
  whose pod id, owner or creation time conflicts with the inventory stays unmatched, and a rule name
  over 200 bytes is rejected.
- The asset page's Blast radius panel on a Kubernetes workload (Deployment, StatefulSet, DaemonSet, Job)
  showed "Isolated" because the workload row has no outgoing edges. "Can reach" now shows what the
  workload's pods reach, says "Through its N pods", and shows an error when the pods cannot be read
  instead of an empty result. `GET /api/assets/{id}/blast-radius` returns `via_pods` for these walks and
  `503` when they cannot be measured. "Reached by" is unchanged, and so is the blast radius that scoring
  and decisions use.
- A person can edit an agent's suggested "expected" mark: "Edit and mark expected" on the suggestion opens
  the mark form with the agent's reason and expiry, and saving stores the admin's own confirmed mark. A
  confirmed suggestion now shows both who suggested and who confirmed it, and the `expected` object in
  `GET /api/assets/{id}/runtime-events` carries `confirmed_by`.
- The asset page header names Kubernetes types in full (Deployment, StatefulSet, DaemonSet, Job, Pod,
  Cluster, Namespace, Service account) instead of "Deploy" or the raw type id.
- Finding explanations distinguish modeled internet paths from confirmed direct public access.
  Context responses expose incomplete peer evidence, and adjudication labels unavailable graph witnesses.

- Exposure-based enrichment uses reviewed public grants and public endpoint checks. Missing
  public-access guardrails no longer corroborate a privilege-escalation finding on their own.

- Enrichment uses open peer findings for threat corroboration and distinct escalation techniques across graph modes. Missing graph seeds no longer establish a zero blast radius or verified isolation. Existing scores are refreshed through the scoring-version backfill.

- Enrichment refreshes cached findings when open evidence on their resource changes.
  A connector sync offers findings on both affected resources when a scoring peer moves.

- The runtime image now installs the Debian security fixes published since its pinned base
  image was built (it shipped `libzstd1` without the fix for CVE-2026-124851). CI scans the
  image's Debian packages, audits the full frontend lockfile, and reviews the dependencies a
  pull request adds.

- Upgrade LadybugDB to v0.22.3, resolving multi-hop paths lost when a node table spans
  more than one storage group. Add the 131,112-node upstream reproducer to normal CI,
  stop issuing the obsolete size warning, and invalidate old graph snapshots so they
  rebuild from ClickHouse. Retain legacy status fields and metrics for existing clients.

- Direct-exposure graph investigations and package-host queries now distinguish confirmed
  public entry points from possible public access and downstream reachability.
- Update the pinned Go toolchain to 1.26.11 and patched OpenAPI, compression,
  WebSocket, HTML parsing and OpenTelemetry dependencies. Keep the existing
  deprecated OpenPGP exception explicit; moving it to a separate module is not a fix.
- Finding context reports repository deployment links, distinct workloads, and incomplete
  lookups. Runtime package use requires separate evidence.
- Destructive response plans are rated risky when the exposure peer lookup fails, is unwired,
  or reaches its result cap. A changed safety band is recorded when a cached plan is reused.
- A full correlation sweep removes an internet exposure edge when the asset is observed without
  public access and is not exposed again in that sweep. It previously stayed for up to 48 hours.
  Missing or unknown evidence still leaves the edge to age out.
- The exposure catalog counts an open GKE control plane and unauthenticated public MSK brokers.
- Systemic-score and compliance reads of open findings use less memory on a widely matched check.
- A finding write that carries several rows for the same finding stores only the last. Split
  across write chunks, they were stored as equal versions that readers resolved differently.
- Track AWS organization applicability and per-level SCP completeness, including management
  account and service-linked-role exemptions. Missing organization evidence cannot prove
  unrestricted authority or resolve privilege findings. Posture checks use the observed
  effective tier while preserving ordinary dormancy and configured-grant findings.
- Preserve all compatible permission-boundary and SCP action/resource alternatives;
  reordering equivalent cap statements no longer erases candidates.
- Match GCE and Azure exposure rules to interface/IP-configuration destinations, address
  families and protocol aliases. Azure subnet/NIC checks must admit the same packet.
  Incomplete rule/address/route evidence and evaluation limits retain possible exposure.
- Preserve live GCP grants under compound CEL conditions, retain role/ancestor read failures
  as unknown, and require complete per-principal observations before resolving CIEM findings.
  GCP allow-only role names and permissions no longer lower escalation severity as proven admin.
  Compliance sampling preserves the completeness and structured-grant facts needed to keep
  unknown observations separate from passing controls.
- Preserve raw IAM policy JSON and decode transport encoding only once, retaining literal
  `+` characters through collectors, permission/trust parsing and graph identifiers.
- Remove name-based escalation suppression; missing graph evidence cannot demote a
  finding through principal classification. Scoring version `v2` triggers recalculation
  of existing findings, including public-trust roles without a modeled workload path.
- Preserve Azure ARM scopes, conditions and per-grant exclusion sets, separate data-plane
  permissions, and retain incomplete role evidence. Azure allow-only inventory no longer
  lowers CIEM severity as proven admin; legacy or partial evidence cannot close findings.
- Preserve complete IAM `NotAction` and `NotResource` deny exception sets;
  do not infer unrestricted AWS admin authority from denied or approximated grants.
- Preserve unread permission boundaries and partial SCP collections as uncertain evidence;
  collect boundaries for scoped users too, and keep collector admin hints from overriding
  the evaluated AWS tier. Older inventory without completeness evidence needs a refresh.
- Apply role-trust denies to the assumption method they govern, correct MFA
  condition truth tables, and recognize bare negated organization restrictions
  without crediting unrelated conditions as universal protection.
- Resolve unconditional GCS public-access prevention through the inherited policy
  hierarchy. Unreadable or conditional policies remain unknown, and inherited
  enforcement no longer produces missing-guardrail or public-exposure findings.
  Collection now reads `orgpolicy.policies.get` on the applicable project and
  ancestors; see [GCP permissions](docs/iam/gcp-cspm-permissions.md).

### Earlier changes in 0.1.0

The foundations the work above builds on.

### Added

- Single Go binary (`serve`, `worker` and `scanner` modes) with Postgres,
  ClickHouse and an embedded React UI; Docker Compose and Helm deployments.
- Asset collection for AWS, GCP, Azure, GitHub and
  Kubernetes, plus Okta and Google Workspace identity, with per-field drift
  history.
- A security graph in ClickHouse, projected into LadybugDB for multi-hop
  Cypher, with computed internet exposure and directed BFS risk propagation.
- CSPM checks mapped to CIS and AWS FSBP benchmarks
  ([`docs/cspm-coverage.md`](docs/cspm-coverage.md)), compliance framework
  rollups, and CIEM privilege-escalation detection for AWS, GCP and Azure.
- Vulnerability intel from OSV, CISA KEV and EPSS; VM package inventory from
  AWS SSM Inventory and GCP OS Config; SBOM-based supply-chain graph.
- Nuclei-based active scanning with a template editor, scan profiles and
  schedules, and a generic JSON import for findings from other scanners.
  Scans run one pinned nuclei-templates release, sha256-verified before use
  (`NUCLEI_TEMPLATES_VERSION`/`NUCLEI_TEMPLATES_SHA256` or
  `NUCLEI_TEMPLATES_DIR` to change it); interactsh out-of-band testing is
  off unless `NUCLEI_INTERACTSH_ENABLED=true`.
- Terraform IaC checks and IaC-to-graph correlation (k8s manifests,
  Terraform state, CI-workflow federation, identifiers harvested from repo
  text).
- Contextual 0–100 finding scores with "safe to fix" and "must fix" views.
- LLM-proposed action plans (Claude or any OpenAI-compatible model) routed to
  a human approval queue; no autonomous remediation.
- Agentless VM disk scanning for AWS and Azure, off by default and opt-in per
  connector (`DISK_SCAN_ENABLED`, then an admin enables each connector with a typed
  confirmation; never by API key or MCP): `existing_snapshots` reads snapshots you
  already have, `create_snapshots` also makes short-lived tagged ones with a separate
  dedicated role. Reads ext2/3/4 and XFS Linux boot volumes under MBR or GPT; a disk
  it cannot read is a gap, never a clean result. Asset page panel, Connectors
  controls, `GET /api/disk-scans`, `GET /api/assets/{id}/disk-scan`,
  `GET`/`PUT /api/connectors/{id}/disk-scan` and MCP `get_disk_scan_status`
  ([capabilities](docs/capabilities.md#vm-disk-scanning)).
- Scheduled Cypher detections, Slack and webhook alerting, an MCP endpoint
  with scoped API keys, Prometheus metrics and OpenTelemetry tracing.
- `graph keys rewrap` re-seals every stored connector credential,
  alert-channel secret and TOTP seed under the current `GRAPH_SECRET_KEY`;
  `GRAPH_RETIRED_SECRET_KEYS` (Helm `secret.retiredSecretKeys`) keeps previous
  keys readable during a rotation (deploy/README.md, "Rotating GRAPH_SECRET_KEY").
- TOTP seeds are stored under the same envelope encryption as connector
  credentials, bound to the user's row. `graph user`
  commands need `GRAPH_SECRET_KEY`.
- The container image ships the licence texts of every Go module, npm package
  and LadybugDB component it distributes, under `/usr/share/doc/graph/licenses`.
- Helm: `serviceAccount.azureWorkloadIdentity` labels only the serve and worker
  pods for Azure Workload Identity; ClickHouse `max_concurrent_queries` is
  derived from the replica counts and `config.chMaxConcurrent` (32 with the
  default scanner pod) unless `clickhouse.tuning.maxConcurrentQueries` is set; the
  `$HOME` emptyDir cap (`securityContext.homeSizeLimit`) defaults to 1Gi so
  the nuclei template download fits.
- Helm: nuclei runs in its own scanner pod by default (`scanner.enabled: true`),
  with no `GRAPH_SECRET_KEY`, LLM key, signing secret or cloud identity. The
  chart's Kubernetes RBAC binds only the worker's ServiceAccount, serve mounts
  no API token, and the node posture reader runs as its own ServiceAccount
  without one. `image.digest` pins every graph container by digest. The
  bundled Postgres and ClickHouse take a TLS Secret (`postgres.tlsSecret`,
  `clickhouse.tlsSecret`) with `postgres.sslMode` and `clickhouse.secure` for
  the DSNs. Alert routing labels come from `alerts.labels` and the VMRule's
  selector labels from `alerts.ruleLabels`, both empty by default.
- Docker Compose builds the image from the checkout by default;
  `docker-compose.release.yml` runs a published image and requires
  `GRAPH_VERSION`.
- The bundled datastores (Helm and Docker Compose) create non-admin users:
  the Postgres role `graph` owns the database but is not a superuser, and the
  ClickHouse user `graph` has no DDL and cannot rewrite `audit_events`;
  migrate applies the ClickHouse schema as `graph_migrate`. The scanner
  connects as `graph_scanner`, which reaches River's job tables, the scan
  tables and the assets and findings it reads and writes, and no user, API
  key or connector. The bundled ClickHouse has no passwordless `default`
  user. The admin, schema and scanner passwords
  (`secret.postgresSuperuserPassword`, `secret.clickhouseMigratePassword`,
  `secret.postgresScannerPassword`, `secret.clickhouseScannerPassword`) are
  new required values, and an external datastore with `scanner.enabled` needs
  `secret.scannerDatabaseUrl` and `secret.scannerClickhouseUrl`.
- Helm: the NetworkPolicy is on by default, one per component: the datastores
  accept only the graph pods that hold their credentials, the worker's graph
  RPC only serve and the scanner, and the scanner nothing.
  `networkPolicy.ingressNamespace` (empty by default) limits serve's port to
  the ingress controller and needs `networkPolicy.nodeCIDRs`;
  `config.oauth2Proxy` requires it.
- AWS templates: the Terraform-state read and the execution role's
  Block Public Access write are held to the role's own account
  (`s3:ResourceAccount`), and the execution role cannot act on security
  groups, instances or IAM users tagged `vulngraph-protected`.
- Drift events carry `findings_known`, false when the findings lookup failed
  (the UI shows "Findings unknown"), and the feed drops events whose asset
  ClickHouse marks as a dead ephemeral resource or an IaC declaration. An
  event whose asset context cannot be read is kept.
- `FORGET_ENFORCE_TYPES` accepts only `security_group` and `vpc`; any other
  name stops the worker at startup.
- `sg_rule_remove` revokes only `0.0.0.0/0` or `::/0` rules.
- The email approval-link routes answer 503 when `APPROVAL_TOKEN_SECRET` is
  not set.
- Admin actions are written to `audit_events`: connector create, mode change
  (before and after), delete and purge; user create, SSO provisioning, role
  change, disable, enable and delete, session revocation, TOTP enrolment and
  `graph user token`; API key create and revoke; alert-channel create, update
  and delete; approval-policy changes (docs/security-hardening.md, "Audit
  trail"). `graph user` commands need ClickHouse as well as Postgres.
- Sign-ins (password and SSO, refused ones with the reason and the email
  attempted), sign-outs, manual finding resolves, and saved-query and
  scan-profile create, update and delete are written to `audit_events`;
  refused password sign-ins are logged at warn.
- API keys get 403 (audited as `auth.api_key_refused`) on user and key
  management, connector mode change, purge and delete, approval-policy
  updates and queue verdicts. REST suppress, bulk suppress, suppression review
  and finding resolve on an API key apply the MCP `suppress_finding` rules
  (critical, must-fix, page/high-band and unscored findings refused; at most
  30 days).
- Google sign-in with `GOOGLE_ALLOWED_DOMAINS` also requires the account's
  hosted-domain (`hd`) claim to be an allowed domain.
- `OIDC_REQUIRED_GROUPS` (Helm `config.oidcRequiredGroups`) refuses any SSO
  sign-in that carries none of the listed groups.
- `REQUIRE_ADMIN_TOTP=true` (Helm `config.requireAdminTotp`) refuses password
  sign-in to an admin with no TOTP enrolled (docs/security-hardening.md,
  "Admin MFA").
- The AWS member role template (`graph-readonly-role.yaml`) leaves the
  Terraform-state read off by default (`GrantTerraformStateRead=false`),
  because state files hold secrets.
