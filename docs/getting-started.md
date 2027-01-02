# Getting started

This guide takes you from nothing to a working Vulngraph: first with the bundled demo data, then with your own
cloud accounts, and finally in production. Each step says what you should see.

| I want to | Go to |
|---|---|
| See it working with no cloud account | [Run it locally](#1-run-it-locally) and [Explore the demo](#2-explore-the-demo) |
| Check one cloud account from the command line, with no database | [Quick scan](quick-scan.md) |
| Point it at my own accounts | [Connect your cloud](#3-connect-your-cloud) |
| Run it for real | [Production](#6-production) |

## 1. Run it locally

You need Docker with Compose v2.24 or newer (`docker compose version`). Nothing else: the image builds from
this checkout, so there is no Go or Node toolchain to install. No minimum machine size has been measured;
CI builds and starts this stack on a 4-CPU, 16 GB runner, and the
[Compose README](../deploy/docker-compose/README.md) says what the containers ask for.

```sh
git clone https://github.com/vulngraph/vulngraph
cd vulngraph/deploy/docker-compose
docker compose up -d
docker compose exec serve /graph user create --email you@example.com --role admin
```

The first build takes several minutes; later ones reuse the cache. `user create` prints a generated
password. Open **http://localhost:8080** and sign in with it.

The stack is Postgres (state), ClickHouse (assets, edges, findings, audit log), `serve` (API and UI) and
`worker` (sync, correlation, enrichment, scans). The compose stack generates its own secrets on first start
and keeps them in Docker volumes ([details](../deploy/docker-compose/README.md#secrets)). It is an
evaluation setup. Opted-in disk reads run in the worker there. Use the Helm chart for
anything real ([Production](#6-production)).

Two local-only notes:

- **Safari** refuses the session cookie over plain `http://localhost`, so sign-in loops back to the login
  page. Use Chrome or Firefox, or set `COOKIE_INSECURE=true` in `app.env` for local use only.
- **Small machines.** Set `IMAGE_SCAN_DISABLED=true` or a lower `GRAPH_MEMORY_MB` in `app.env`. See [the Compose README](../deploy/docker-compose/README.md).

## 2. Explore the demo

The demo is a fictional AWS account, Acme, with a public web server, two services, a database, a bucket of
customer exports and a GitHub repository. It makes no cloud calls and needs no credentials. With the demo connector, disk scanning reads a bundled disk image with the same scanner and pipeline used for cloud snapshots; no cloud snapshot is read.

Every page is in the left sidebar, grouped as Triage (Findings, Inbox, Posture, Drift), Inventory (Graph,
Assets, Identity, Data, Domains, Cost), Agent and System. The Agent and System entries are the sections of the
Settings page, so where these docs say **Settings → Connectors**, open **Connectors** under System. On a phone
the sidebar opens from the menu button at the top left. The **Theme** switcher is in the top bar on desktop
and in the sidebar on narrow screens. It offers
Light · Vulngraph, Light · Neutral, Dark, or System, which follows your operating
system. At phone width tables keep their key columns and the page never scrolls sideways.

**Search** in the top bar (or **⌘K**, **Ctrl K** or **/**) finds pages by name and, from two characters,
findings, assets and repositories; arrow keys move and Enter opens. **?** lists every keyboard shortcut,
including the single keys that open pages (**h** for Home, **d** for Inbox and so on). Hovering a link
to an asset, or one of a findings list's first rows, starts loading it, so the page usually opens on its data.

| Page | What it shows |
|---|---|
| Home | The estate at a glance: the Urgent findings (the Findings Urgent tab), findings in the top score band (a band, not the Urgent set), connectors synced, posture (failing, partially assessed and not assessed controls apart) and the decisions waiting for a person |
| Findings | Three tabs, each with its count. **Urgent** (the default unless it is empty) is the evidence-based [must-fix](capabilities.md#prioritisation) class: a real attack path that is exploitable, an active threat, or a live leaked key, with a "why urgent" chip on each row. It is not the score band Home's top-band card counts; when it is empty it says no finding is currently urgent, counts the unclassified and elevated ones and links the elevated set, never that nothing is reachable. **Quick wins** lists low-risk fixes with evidence that the resource is not internet-facing or production; unknown never qualifies. **All** is every open finding, ranked by score; a link from another page that names a filter opens it. Old `?view=mustFix` and `?view=startHere` links open Urgent and Quick wins. A grouped row shows a fix only when every instance shares it, otherwise "fixes differ per instance". An AWS role's or user's blast radius reads "at least N", and so does a walk cut at its 500-asset budget. A finding page leads with a **Where** card: what is affected, where it lives, whether it runs, internet exposure, what it reaches, where it came from, its owner and the fix, each reading "unknown:" with the reason when the evidence is missing; the severity reasoning and risk story are under **How this was decided** |
| Inbox (`/decisions`) | What was proposed, its consequence, and who approved, denied or asked for changes; Knowledge proposals link to human review. A read-only `observe` decision is labelled **Read-only**; the safe-to-fix band grades only state-changing ones |
| Posture | Which clouds are assessed, then the failing controls ranked by severity and resources, each with its failing checks, the resources they fail on and the fix. Controls that cannot be assessed yet are grouped apart with the reason and what unblocks it (a stale connector is named, with why); controls for clouds with no connector are out of scope and collapsed at the bottom. Framework tags filter the page and show coverage, not a score. An admin can mark a failing resource intended for a control (a reason and an expiry), and the control lists it. The NIST requirements section opens collapsed with its counts and pages failing first when expanded. Only live evidence fails a control; a check found only in a repository's Terraform or manifests is shown as "declared in code", never as a failure |
| Drift | Inventory changes in the window: new assets, new exposures, exposures removed and changed assets. Routine churn is grouped into one row per kind, type, account, region and name pattern (dozens of `vol-#` volumes, autoscaler nodes; only generated digits and ids are masked, so names that differ in letters stay apart), with exact counts, findings and worst risk per row; expand a row for its members or switch to the flat list. Filter by kind, provider, account, region, asset type, findings, exposure and text; the filters live in the URL. An admin can hide a group, or a whole type, from this page for up to a year (30 days by default); the dialog says how many current changes the rule covers. Hiding never touches findings, scores or alerts, a new exposure is hidden only by a confirmed rule for one account, and the page always says how many changes are hidden. A new asset reads "created" or "launched" only when its own creation time is within a day of first being seen; otherwise "first seen", which may also mean newly readable |
| Graph | Plain-English questions, read-only Cypher, a row of **Quick starts** (the Kubernetes ones, **Exposed K8s workloads** and **Full supply chain attack path**, appear only with a Kubernetes connector) and the full query library ([query cookbook](queries.md)). The results table shows a node's **Graph risk** (its propagated graph score, what the quick starts filter on) and its **Worst finding** apart. With an LLM configured, **Ask AI** answers a question in words built from the rows the query returned, and says which part of the question the graph could not apply. Every result has a **Graph / Table** switch; a result of 40 or more nodes opens as a table |
| Assets | The inventory, opening on **Cloud & infrastructure**, with tabs for **Code**, **Software** and **Identities**. Search takes a name, an IP or a CIDR, an ARN, a DNS name, an image digest or `repo:tag`, a package `name@version` or a repository, and each hit says what it matched; filters cover account, region, owner, environment, exposure, KEV, must-fix, risk band and tags. Each row says what the asset is, where it lives, who owns it and why it is risky. An asset's risk is its worst open finding score, and an image's or VM's row counts its own findings only. The exposure badge reads **Internet-exposed**, or **Possibly internet-exposed** when only possible, by the same rule as the asset page, never a public IP or domain alone ([the Assets page](capabilities.md#the-assets-page)) |
| Identity | People and workload identities, roles by purpose and escalation paths. The people count reads unknown, a lower bound, when people sign in through SSO or SAML and the directory behind it is not collected. The IAM line counts IAM users with console sign-in, once per account; roles are not counted there |
| Data | Data stores by likely data class, with public access and encryption at rest; what was never observed reads unknown |
| Domains | Monitored domains and look-alike domains found for them. **Attack Surface** counts exposed assets at every exposure tier, not only confirmed ones |
| Cost | What AWS billed over the last 30 days (actual), by day, service and account; orphaned or forgotten resources you could save (idle volumes and Elastic IPs, old snapshots, unused AMIs, load balancers with no targets, long-stopped instances), priced at list prices where the facts allow (estimated) and flagged when DNS still points at them; security spend anomalies (LLMjacking, mining), raised as findings; billed resources carrying serious findings; and the state of AWS billing collection. An account with no billing data reads not priced, never $0 ([the Cost page](capabilities.md#the-cost-page)) |
| Settings → Connectors | Each connector's health: `ok`, `in_progress`, `partial`, `stale`, `pending`, `error`, `interrupted` (a deploy cut the last sync off; retried) or `disabled`. A partial sync's note names what it did not read and why; an in-progress one also lists when each part was last read in full |

1. Go to **Settings → Connectors → Add connector**, choose the provider **demo**, give it a name and create it.
2. Click **Sync now**.
3. Optionally add a monitored domain with look-alike domains for the Domain Monitor page:
   `docker compose exec serve /graph demo seed`

What you should see, and when:

| Time after the sync | What appears |
|---|---|
| Within a minute | Assets, the posture findings, the benchmark control rollup, the Drift page |
| About 5 minutes after the worker starts | The graph: attack paths, blast radius, the Graph page queries |
| About 12 to 16 minutes after the worker starts | Known-exploited and package vulnerability findings, which need internet access to OSV and the CISA KEV feed |
| About an hour after the first sync | Measured blast radius on the asset pages. A full correlation sweep runs every 30 minutes (`CORRELATE_INTERVAL`) and covers an asset only when it starts more than 30 minutes after the asset was first seen; until then a blast radius reads unmeasured. The demo has no Urgent finding: its escalation stays Elevated, because the role's blast radius is a floor under 5 |

Then try the [examples](examples.md): ask the graph a question, see why the escalation is Elevated, trace a package
to its repository. The [query cookbook](queries.md) lists every ready-made query.

On Finding Detail, **Continue with my agent** copies a prompt for your MCP client. An admin can use
**Teach Vulngraph** to add missing environment or repository context inline. Start a coding agent with
`?profile=developer`; it can plan and open a code-fix PR using its own access, then link it for later
live verification ([agent access](agent-access.md#code-fixes-through-pull-requests)).

To see the checks without the stack at all: `docker compose exec serve /graph scan demo`, or install the CLI
([quick scan](quick-scan.md#install)) and run `vulngraph scan demo`.

## 3. Connect your cloud

Every collector is read-only. [Connecting your accounts](connecting.md) walks through each provider step by step. Create the connector under **Settings → Connectors → Add connector**, then
**Sync now**. The first sync takes a few minutes for a large account; the graph follows shortly after.

Cloud-write containment is optional and requires an explicitly enabled execution role and human approval;
read-only connectors hide the non-runnable cloud-write controls. Code PRs use your agent's own access instead.

| Provider | What you provide | Grants and setup |
|---|---|---|
| AWS | `role_arn` (a role Vulngraph assumes) and `region` | [`iam/`](iam/README.md) lists the read-only policies |
| AWS Organization | A management role and an external ID | [`onboarding-aws-org.md`](onboarding-aws-org.md): one StackSet puts a read-only role in every account, including new ones |
| GCP | `project_id` | [`iam/gcp-cspm-permissions.md`](iam/gcp-cspm-permissions.md) |
| Azure | `subscription_id` | [`iam/azure-permissions.md`](iam/azure-permissions.md) |
| Oracle Cloud | An API signing user (tenancy, user, fingerprint, private key), region, compartment and namespace | [Oracle Cloud Infrastructure](connecting.md#oracle-cloud-infrastructure): read-only policies per compartment |
| Cloudflare | Account ID, a zone ID (or account-wide discovery) and an API token with Zone Read and DNS Read | [Cloudflare DNS](connecting.md#cloudflare-dns) |
| GitHub | A GitHub App: app id, installation id, private key | [`iam/identity-and-code-connectors.md`](iam/identity-and-code-connectors.md) |
| Kubernetes | Nothing; it uses in-cluster credentials | [Kubernetes connector RBAC](../deploy/README.md#kubernetes-connector-rbac) |
| Okta, Google Workspace | An API token, or a service account with domain-wide delegation | [`iam/identity-and-code-connectors.md`](iam/identity-and-code-connectors.md) |

A VM with no software inventory can also be read from a disk snapshot, once an admin opts that connector in
([disk scanning](capabilities.md#vm-disk-scanning); off by default).

For AWS you can also grant Vulngraph read access to Terraform state so that live resources are linked to
the repository that defines them ([`iam/README.md`](iam/README.md)). State files can hold secrets, so read
that page first.

If you would rather not run the stack yet, [`vulngraph scan`](quick-scan.md) checks one AWS, GCP, Azure, Okta or
Google Workspace account from environment credentials and stores nothing.

## 4. Turn on the LLM (optional)

Inventory, checks, scanning and scoring work without an LLM. An LLM adds the plain-English query box,
the chat panel, remediation proposals and the triage of look-alike domains.

The chat panel has Normal, Wide and Expanded widths and a drag handle for a custom width. Its live
tool trail shows “Checked N sources”. Chat can draft Suppress Finding, Accept Risk Verdict and Compliance
Exception dispositions; an admin must confirm them.

Put the provider in `deploy/docker-compose/app.env` (git-ignored) and run `docker compose up -d` again:

```sh
ANTHROPIC_API_KEY=...
# or any OpenAI-compatible endpoint, hosted or local:
# LLM_PROVIDER=openai
# LLM_API_KEY=...
# LLM_BASE_URL=http://host.docker.internal:11434/v1
# LLM_MODEL=...
```

[`llm-providers.md`](llm-providers.md) covers providers, budgets and what is sent. A configured provider
receives finding and graph context, so use a local endpoint if that data must stay in-house. The model only
proposes: a state-changing action runs only after a person approves it.

## 5. Keep the data fresh

Each connector fully re-syncs every 2 hours by default. Set `SYNC_INTERVAL` to change it: the scheduler
checks every 5 minutes, so about 5 minutes is the fastest cadence, and quiet connectors back off, up to
12 hours. After every sync the graph is re-correlated and rebuilt.

**AWS, from CloudTrail.** Between those syncs, every check also reads each AWS account's CloudTrail event
history for writes since its regions were last read, and syncs a written account within minutes instead of
at its next periodic sync ([how](connecting.md#aws-changes-from-cloudtrail)). It needs no setup.

**GitHub, event-driven.** Set a `webhook_secret` on the GitHub connector, then add a GitHub webhook that posts
to `https://<your-host>/api/webhooks/github/<connector-id>` with the same secret. A verified event syncs that
connector immediately, and a burst of events coalesces into one sync.

**Provider change notifications.** Set a `change_event_secret` when you create a connector and run one
of the small relay functions next to the provider's own event service. A signed notification asks for a
sync of that connector, no sooner than five minutes after its last one.
[Connector change events](connector-change-events.md) has the setup for each provider and the limits.

**EC2 security-group rules.** An AWS connector can read rule changes from an SQS queue and refresh only
the group that changed ([setup](connecting.md#refresh-an-ec2-security-group-after-a-rule-change)).

**Any other event.** Anything that can make an HTTP call can trigger a sync:

```sh
curl -X POST https://<your-host>/api/connectors/<connector-id>/sync \
  -H "Authorization: Bearer $GRAPH_ADMIN_API_KEY"
```

The call returns 202 and queues one sync, however many events arrive. For example, an EventBridge rule on
security-group or bucket-policy changes can call it through an API destination. The key needs the `admin`
scope, so store it as a secret. Without one of these triggers, cloud connectors run on the schedule.

**Right now.** An agent can ask the cloud directly whether a finding is still true: **Verify live** on a
finding, or the `live_aws_describe` and `get_cloudtrail_events` MCP tools. The worker makes the calls,
assuming the connector's read-only role through STS; they are admin-gated and audited.

**Drift analysis.** `DRIFT_ANALYSIS_ENABLED=true` adds advisory LLM analysis of
inventory changes on the Drift page and over MCP. It cites affected assets and
never starts an external scan or changes cloud resources.

## 6. Production

The Compose stack is for evaluation. For production use the Helm chart, as below, or on AWS without
Kubernetes the [ECS Fargate module](../deploy/terraform/aws-ecs/README.md); [Choosing a deployment](deployment-options.md)
compares them.

1. Follow the [deploy quickstart](../deploy/README.md#quickstart): generate the secrets once and keep them.
2. Start from the hardened values overlay, [`deploy/helm-values/hardened.yaml`](../deploy/helm-values/hardened.yaml).
   It refuses to install until every setting only you can supply is set.
3. Work through the [production checklist](production-checklist.md).
4. Choose sign-in: local accounts, Google OAuth, Okta OIDC, GCP IAP, or an oauth2-proxy
   ([sign-in and ingress](../deploy/README.md#sign-in-ingress-and-extra-settings)).
5. Use cloud-native identity for the collectors instead of keys: [OIDC federation](../deploy/README.md#cloud-auth-oidc).
6. Verify the release image before you run it: [verifying a release image](../deploy/README.md#verifying-a-release-image).

With the Helm chart, the scanner runs in its own pod with no encryption key, LLM key or cloud identity, and the application's
ClickHouse user cannot change the schema or rewrite the audit log
([security hardening](security-hardening.md)). Every outbound connection is listed in
[configuration](configuration.md#network-egress); `OFFLINE_MODE=true` turns off the ones that can be.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Sign-in returns to the login page | Safari over plain http. Use another browser, or `COOKIE_INSECURE=true` locally. |
| The Graph page says "Graph engine not ready" | The graph is built by the first correlation sweep, about 5 minutes after the worker starts. Check `docker compose logs worker`. |
| No vulnerability findings after the sync | They come from OSV and CISA KEV, about 12 to 16 minutes after the worker starts, and need outbound internet. `OFFLINE_MODE` or `INTEL_OSV_DISABLED` turns them off. |
| "failed to create connector" for `demo` | The database was created before the demo type existed. Reset a throwaway stack with `docker compose down -v`, which deletes its data. |
| Port 8080 is in use | Stop what is using it, or change the published port in `docker-compose.yml`. |
| The build or the stack runs out of memory | Give Docker more memory, or use the switches in step 1. |
| A connector shows an error | Open it under **Settings → Connectors** for the message. A permission error names the missing grant. The advice under it follows the error: credentials and permissions only for a refused credential or missing permission; a cancelled or timed-out read says it was interrupted, not refused, and the next sync retries it. |
| A connector shows `in progress` (amber) | Only a budget left the sync partial: the time budget, a read budget or a rate limit, or a region the collector's network cannot reach. What it read is current, and a large account or installation is read in full over the next syncs. Nothing needs fixing unless a region stays unreachable (check the collector's egress). |
| A connector shows `partial` (red) | The sync finished but something no budget explains was not read. Its note names what, where and why (a missing permission, a failed read). Fix the cause; another sync will not. |
| The Graph or Data page says "The graph engine is restarting, retrying (attempt n)" | The worker is restarting (for example during an upgrade) or still loading the graph. The page retries with backoff for about two minutes, then says "The graph engine is restarting. Try again in a moment." Reload once the worker is running again (`docker compose logs worker`); the Data page's tiles read unknown meanwhile, never 0. |
| Reachability or a blast radius reads "not measured" or "unmeasured" | No current correlation sweep covers the asset (the worker has not completed one in 48 hours, or the asset is newer than the last one), or the graph does not walk out of that asset type. The served graph's "not reached" expires with the sweep behind it, and a failed sweep queues a graph rebuild. Check `docker compose logs worker` for correlation errors. |

## Upgrading and removing

Compose rebuilds from the checkout on every `docker compose up -d`; migrations run as part of the stack. Pull the new
sources first, and read the [changelog](../CHANGELOG.md) for breaking changes. See
[Upgrading](../deploy/docker-compose/README.md#upgrading) and, for Helm, [upgrading the chart](../deploy/README.md#upgrading).

`docker compose down` stops the stack and keeps your data. `docker compose down -v` also deletes the
volumes, which removes every collected asset and finding.
