# Examples

Every image on this page, except the two agent recordings, which say otherwise, is Vulngraph running against the bundled demo account, Acme. Its data
is fictional. Load it yourself with the [demo connector](getting-started.md#2-explore-the-demo). Where a step uses an
LLM, the page says so, and the domain-monitor verdicts are fixed sample text.

## Walkthrough: from the Urgent tab to a fix

1. **Start at Home.** Four findings scored in the top band. That is the score band; the Urgent card
   beside it is the separate, evidence-based set, and on the demo it reads "No urgent finding" and says
   that is not evidence that nothing is reachable or exploitable.

   ![Home: no urgent finding, four findings in the top score band, 1 of 10 in-scope controls passing and 33 inventory changes, then the highest-scored signals](images/overview-dark.png)

2. **See why nothing is urgent.** **Findings → Urgent** is empty and counts the elevated findings: an
   urgent signal whose reach or blast radius is unknown or below the bar. The `iam:PassRole` and
   `ec2:RunInstances` escalation on the `acme-web` role is one of them. It has a modeled internet path and
   an active escalation path, but its blast radius is a floor of 2, "at least 2": the graph does not model
   the data-plane access the role's policies grant. Must-fix treats a floor under 5 as unknown, not small,
   so the finding is Elevated, not Urgent.

   ![The Urgent tab: no finding is currently urgent (Urgent 0 of 47 open findings), and that is not evidence that nothing is reachable or exploitable](images/must-fix-dark.png)

   ![The All tab filtered to aws-privesc-11: one issue, the iam:PassRole and ec2:RunInstances escalation, on one affected resource](images/escalation-dark.png)

3. **Open it.** The finding page leads with where it is: what is affected, where it lives (images, account,
   region, repository or file), whether it runs (from the resource's own run state, never from its
   presence in the inventory), whether it is internet-exposed, what it reaches, where it came from, its
   owner and the one-line fix, each with "unknown:" and the reason when the evidence is missing, and
   "possibly:" when the configuration allows it but nothing confirms it. Below that come the verdict and the score broken into its factors (base severity, blast radius,
   internet reach and the rest); the severity reasoning and the risk story sit under "How this was decided".
   **Verify live** asks the cloud directly whether it is still true before anyone acts.

   ![Finding detail for the escalation: the Where card (the acme-web role in demo-acme, reachable from an internet-exposed asset, reaching at least 2 other assets, no linked repository, owner and environment unknown, the fix), then Elevated, why it scores 54 and its fix safety](images/finding-detail-dark.png)

4. **See what it touches.** From the web server, the blast radius reaches the admin role, its policies and a
   secret.

   ![Asset detail: acme-web-1 and its blast radius](images/asset-detail-dark.png)

5. **Fix it.** The fix is to scope the permission; Vulngraph proposes it and a person applies it.

## Walkthrough: from a vulnerable package to the repository to fix

1. **See it ranked.** Both Acme services run LiteLLM 1.83.0, which matches 16 advisories, four of them on
   the CISA known-exploited list. Each advisory names its fixed version.

   ![The findings list filtered to supply chain: 16 LiteLLM advisories scored 50 to 93, the known-exploited ones marked KEV, each with the fixed version](images/prioritised-findings-dark.gif)

   ![Clip: the All tab of Findings ranked by score, the top LiteLLM advisory opened to its fix and the affected package](images/clip-findings-dark.gif)

2. **Find where it runs.** One query returns every service and its image; expanding the images adds the package.

   ![Where litellm runs](images/litellm-where-running-dark.png)

3. **Find who owns the fix, and whether it is exposed.** Only `ai-gateway` is reachable from the internet,
   and it was deployed from `acme-corp/ai-gateway`. `support-bot` runs the same library with no path from the
   internet, so it can wait.

   ![Repository to service to image to package, with the internet link](images/supply-chain-dark.png)

4. **Fix it in that repository,** upgrade to a release that names the fix, then re-sync. The finding
   resolves when the package is gone from the next sync.

## Where would we fix this? Your team's knowledge

The graph shows which repository declares a resource. It cannot know the runbook, the team that
answers for it, or a rule such as "never fix in the console". A person declares those once, and an
agent gets them with the evidence. The two recordings in this section and the next ran against a
LocalStack AWS account, not Acme, with a ground rule declared for the recording.

1. **Declare it.** An admin opens **Settings → Knowledge & Skills** and declares a `runbook` for the S3
   buckets and a `ground_rule`: "fix click-ops resources through a Vulngraph proposal that a second
   admin approves, then import them into Terraform". A repo can say the same in
   `.vulngraph/context.yaml` on its default branch, for example `rules:` and `runbook:`, and an
   admin accepts what the file says about an account ([repo files](notes.md#repo-files-vulngraphcontextyaml)).

2. **Ask in plain language.** The agent calls `get_asset_context` on the bucket and reads
   `fix_location` (which repo, path and team the graph points at) and `knowledge` (what people
   declared). It answers with what applies and says where each part comes from. Each claim carries a
   `use` label: `answer` is stated with its citation, `verify_first` is stated as unchecked, and a
   `lead` is never stated as fact. In the recording no repo declares the bucket, so the answer is the
   ground rule and the S3 runbook, not a repository.

   ![Claude Code, connected to Vulngraph over MCP, is asked in plain language where to fix the public acme-public-reports bucket, in an AWS account emulated by LocalStack. It looks the bucket up in Vulngraph and answers in four lines: no repo declares the bucket, the estate rule (fix by PR) does not apply, so a ground rule declared for this demo does (fix click-ops resources through a Vulngraph proposal that a second admin approves, then import them into Terraform), and it names the S3 runbook. The asset page in Vulngraph then shows the critical finding, S3 bucket is publicly readable. Sped up; the model's thinking time is cut](images/mcp-where-to-fix-dark.gif)

3. **When the evidence changes.** An hourly check compares each repo, path and team claim with the
   graph. If the graph now names another repo or team, the claim is `contradicted` and the agent is
   told `verify_first`. A claim that nobody has looked at again by its `verify_by` date reads the
   same way. If the asset is gone, or the claim's audience or the agent's accounts no longer include
   it, the claim is not served at all; the agent's next read does not show it.

4. **When the agent learns something.** An agent that works out the deploy repo can
   `propose_knowledge` with the assets or findings that show it. The proposal is a `lead` that only
   that agent reads. A person accepts or rejects it in **Settings → Knowledge & Skills → Proposals & Leads**, and the admin
   who owns the agent's key cannot accept it.

Teams can also install investigation skills, which agents load with `list_skills` and `get_skill`.
A skill says how to investigate; it never grants a permission. See [Notes](notes.md),
[Agent skills](skills.md) and [Agent access](agent-access.md#finding-where-to-fix-an-asset).

## Quick scan from the CLI

To see findings without running the stack, install the CLI and scan the bundled Acme account. It
needs no database and no credentials, and it stores nothing
([quick scan](quick-scan.md)).

```sh
curl -fsSL https://github.com/vulngraph/vulngraph/releases/latest/download/install.sh | sh
vulngraph scan demo --severity high
```

```text
SEVERITY  CHECK                                     RESOURCE                              REGION     TITLE
critical  aws-iam-user-no-mfa                       arn:aws:iam::demo-acme:user/dana.ops  global     IAM user with console access has MFA disabled
high      aws-ec2-imdsv2-not-required               i-0acme00000000web1                   us-east-1  EC2 instance allows IMDSv1 (SSRF token theft risk)
high      aws-security-group-world-open-admin-port  sg-0a1b2c3d4e5f60001                  us-east-1  Security group exposes an admin port to the internet

3 finding(s) across 36 asset(s) (1 critical, 2 high)
18 lower-severity finding(s) hidden by --severity
```

On a terminal the table is fitted to the width: REGION is dropped first, then RESOURCE and TITLE are
cut with `…`. `--wide` prints it in full, and piped output and `--format json` always carry full values.
The installer needs a published release.

![scan demo runs in the Vulngraph container image (docker run ... scan demo) with networking disabled, against Acme, the fictional AWS account bundled as fixture data. The --severity high scan lists the three most serious findings in about half a second: an IAM user without MFA, an instance allowing IMDSv1, and a security group open to the internet on an admin port. A --format json | jq count then shows 36 assets, 21 findings and a complete, non-partial scan](images/quick-scan-dark.gif)

## More queries

[`queries.md`](queries.md) lists 72 Cypher queries, most of them from the Graph page's 79 examples, grouped by what they answer.

## Check the graph first, then verify live

Reading the graph needs no access to your cloud. The collectors hold the read credentials, so a person on
a viewer role or an agent with a read-scoped key asks questions of the stored graph and never touches an
account. When an answer is unclear, for example because the data is a few hours old or the graph names a
gap such as a network ACL it does not model, an admin (or an admin-scoped key) can ask the cloud directly.
**Verify live** on a finding does it from the UI, and the MCP tools `live_aws_describe` and
`get_cloudtrail_events` do it for an agent. The worker makes live calls, assuming the connector's read-only role
through STS; they are admin-only by default (`LIVE_CLOUD_TOOLS_ROLE`) and write an audit row before they run.

An illustrative exchange (the demo account has no live cloud behind it, so this one is not a recording):

> **You:** Is acme-web-1 still reachable from the internet?
>
> **Agent** (calls `run_cypher`, read-only, no cloud access needed):
> ```cypher
> MATCH (a:Asset {name: 'acme-web-1'})-[x:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN a, x
> ```
> One edge, last confirmed at the previous sync. A network ACL on its subnet is not modelled, so I would
> like to check the live security group before saying it is still open.
>
> **Agent** (calls `live_aws_describe` with the connector, `action: describe_security_group` and `resource: sg-0a1b2c3d4e5f60001`; the region comes from the graph,
> audited, admin only): the rule allowing `0.0.0.0/0` on port 22 is still there.

The graph can be read by anyone with access. A live call costs an audited cloud API call and needs an admin,
so use it when the graph says it is not sure.

If the live check instead shows that port 22 was closed, an admin MCP client can
request a reread of that group and follow its refresh ID through correlation.
Query the finding and its graph path again when the worker reports ready.
[Reconcile a discrepancy reported by an agent](connecting.md#reconcile-a-discrepancy-reported-by-an-agent).

## Ask the graph

Everything is a node or an edge, so a question that spans tools is one query. The Graph page ships 79
ready-made queries and takes plain English when an LLM key is configured. Any MCP client can run the
same queries through `/api/mcp` and the read-only `run_cypher` tool.

> **You:** Show me all external assets deployed in us-east-1 in AWS
>
> **Agent** (calls `run_cypher`):
> ```cypher
> MATCH (a:Asset)-[x:ExposedToInternet]->(i:Asset {id: 'internet'})
> WHERE a.region = 'us-east-1' AND a.provider = 'aws'
> RETURN a, x, i
> ```

![The same query in the Graph page: acme-web-1 and ai-gateway, both connected to the internet](images/external-us-east-1-dark.png)

The plain-English box produces the same shape of query from the same question. The model writes the
Cypher, the graph answers.

![Typing a question in plain English; the generated Cypher runs and the graph shows the two internet-exposed assets](images/ask-in-english-dark.gif)

**Ask AI** (on Graph, Identity and Data) runs the question and answers it in words above the
result. The answer is built from the rows the query returned, not from the model's prose: how many
nodes of each type (the internet node is not counted), the relationships between them, the riskiest
and most-connected nodes by name, and a note when the query's `LIMIT` or the server's result cap was
reached. The `LIMIT` is judged from the engine's own row count (`result_rows`), because nodes and
relationships are deduplicated across rows. Beside it:

- **What the query checked**: the generated query's patterns, condition, sort order and limit,
  read from the Cypher itself.
- **Looking for (the AI's reading)**: the model's one-sentence reading of the question, labelled as
  the model's.
- **Not applied**: any part of the question the query does not apply. The model lists what the
  graph cannot express, and the server checks independently whether a filter the question states
  (internet exposure, world-open ingress such as 0.0.0.0/0, KEV, encryption, admin) appears in the
  query's `MATCH` or `WHERE`; the server's checks are always shown, whatever the model said. An
  exposure question whose query filters on `exposed` is flagged too: `exposed` is 1 only for
  confirmed exposure, so possible-tier assets are left out. For example, asking for roles
  "created last week" returns matching roles of every age and lists "created last week" under
  Not applied because `IamRole` carries no creation timestamp; asking for admin on GCP or Azure
  identities likewise lists admin under Not applied (`is_admin` / `admin_known` are recorded for
  AWS IAM roles/users and Identity Center permission sets).

The question stays in the box, so it can be edited and asked again, and the generated Cypher is one
click away. A failure always says why: no LLM provider configured (400), a generated query that is
not read-only or that the engine rejects (422), too many questions (429), the AI budget spent or the
provider erroring (503), or a timeout (504).

Every graph result (Graph, Identity, Data, Domains, and the reach and blast-radius graphs on asset
and finding pages) has a **Graph / Table** switch. The table lists each node's name (linked to its
asset page; the internet, wildcard-secret and data-class nodes have none), type, provider, account,
region, worst finding score and band, open-finding count and its
relationships in the result (`CanEscalateTo → break-glass`), with a second tab listing every
relationship as source → relationship → target. It sorts by any column, pages at 50 rows, and
takes the same search box and filter chips as the graph. The choice is remembered per page. With no
choice made, a result of 40 or more nodes opens as a table, because fitting that many on the canvas
zooms out past the point where names are drawn; so does a result whose nodes mostly have no name.
Smaller results open as a graph.

## Where is this package running?

Package inventory is not in the in-memory graph, so Cypher cannot match `Package` or `RunsPackage`.
Query the services and the images they run, then select an image and choose **Expand**: expanding a node
reads its packages from ClickHouse on demand.

```cypher
MATCH (w)-[ri:RunsImage|RunsImageAsset]->(img:Asset)
RETURN w, ri, img
```

![ai-gateway and support-bot run two images; expanding them adds litellm, which both images run](images/litellm-where-running-dark.png)

The same LiteLLM release (1.83.0, affected by CVE-2026-40217, which CISA lists as exploited) runs on two
services. Only `ai-gateway` faces the internet: add the `ExposedToInternet` match from the next query to see which.

A script or an agent gets the same answer in one call from the structured query API, seeded with the
package:

```sh
curl -s -X POST http://localhost:8080/api/graph/query \
  -H "Authorization: Bearer gph_..." -H "Content-Type: application/json" \
  -d '{"seed": {"ids": ["pkg:pypi/litellm@1.83.0"]},
       "traverse": [{"edge_types": ["runs_package"], "direction": "in"},
                    {"edge_types": ["runs_image"], "direction": "in"}]}'
```

## Which repository is it coming from, and is it exposed?

```cypher
MATCH (repo:Repo)-[d:DeploysToService]->(w:Asset)-[x:ExposedToInternet]->(i:Asset {id: 'internet'})
MATCH (w)-[ri:RunsImage|RunsImageAsset]->(img:Asset)
RETURN repo, d, w, x, i, ri, img
```

Expand the image to bring in its packages:

![acme-corp/ai-gateway deploys the ai-gateway service, which is exposed to the internet and runs an image; expanding the image adds litellm](images/supply-chain-dark.png)

The fix goes to `acme-corp/ai-gateway`. `support-bot` runs the same library but has no path from the
internet, so it does not appear.

## Why a finding scores what it does

The Urgent tab holds only findings with an exploitable path from the internet and real blast radius, an observed active compromise such as stolen credentials in use, or a credential leaked in a public repository that is not known to be revoked. It is not the score band: [prioritisation](capabilities.md#prioritisation) lists every class. On the demo the `acme-web` escalation is Elevated: its role's blast radius is only known as a floor ("at least 2"), and a floor under 5 is unknown, not small.

Open a finding to see its evidence: the Where card (what is affected, where it is, whether it runs, its
exposure and reach, where it came from, its owner and the fix), then the score broken into its factors
(base severity, blast radius, internet reach and the rest), with the severity reasoning, the graph facts
it is grounded in and the risk story under "How this was decided".
**Verify live** asks the cloud directly whether it is still true.

![Finding detail for the PassRole and RunInstances escalation: the Where card, then Elevated and why it scores 54](images/finding-detail-dark.png)

## Blast radius of one asset

![Asset detail for acme-web-1: its details, tags, two findings and a blast radius of at least 5, a graph reaching the admin role, a policy and a secret](images/asset-detail-dark.png)

![Assets on Cloud & infrastructure filtered to Exposure: either: ai-gateway and acme-web-1, both possibly internet-exposed, each row with why it is risky, where it lives, its owner and environment; acme-web-1's risk 54 is its worst of 2 findings](images/assets-internet-facing-dark.png)

![Clip: the asset list filtered to either exposure tier, then acme-web-1 opened in the side panel with its exposure, its findings and the assets it can reach](images/clip-assets-dark.gif)

## What changed

Every sync records new assets, changed fields and new exposures, so "what changed since the last
sweep" has a direct answer.

The Home page shows it below the Urgent and top-band cards and the highest-scored open findings: the
recent inventory and exposure changes with the findings attached to each.

![The Home page: no urgent finding, four in the top score band, the highest-scored signals and the 33 recent inventory and exposure changes](images/home-changes-dark.png)

The Drift page lists every change with its findings.

![The Drift page: 33 changes from the first sync, filterable by New, Changed, Exposed and Removed, each with its findings](images/drift-dark.png)

![Clip: scrolling the Drift page, each new asset listed with its type, account and findings](images/clip-drift-dark.gif)

With an LLM configured, the chat panel answers the same question in words. It reads the same data through
read-only tools (`list_findings`, `list_connectors`, `run_cypher`, and `get_cloudtrail_events` for who made a
change). This recording asks "What changed in my environment since the last sync?". The model says there is no
sync-to-sync diff tool, infers the changes from first-seen times, and flags what it could not check.
That remark is historical: MCP now offers `diff_scope` for scoped drift comparisons.

![The chat panel answering what changed: 14 new LiteLLM vulnerabilities with the known-exploited ones, two images that could not be scanned, and what it did not verify](images/chat-changes-dark.gif)

This answer was written by a model, so wording and details vary between runs and between models. Check a
claim against the finding or the graph before you act on it. The fixed versions in this recording are the
model's reading of the advisories. The finding pages show each advisory's own fixed version.

## What changed, and does it need investigation?

With `DRIFT_ANALYSIS_ENABLED`, the Drift page and the read-only MCP tools
`list_drift_analyses` and `get_drift_analysis` describe inventory changes and
cite the affected assets. Advice is LLM-derived. A failed or over-budget
analysis remains unknown; it never starts a scan or changes cloud resources.
Open the cited asset to inspect the evidence before acting.

## Identity

![The Identity page: people with cloud access, workload identities and IAM attack chains](images/identity-dark.png)

![Clip: the Identity page's summary and graph, the graph opened fullscreen, then the People tab listing an IAM user without MFA](images/clip-identity-dark.gif)

## Data stores, ranked by exposure

Classes are inferred from names and tags, and the page says so: nothing reads object contents, so an
inferred class is a lead to verify.

![Data security: one sensitive store, acme-customer-exports, flagged unencrypted and inferred as PII](images/data-security-dark.png)

![Clip: the Data page, then acme-customer-exports opened in the side panel with its classification and its findings](images/clip-data-dark.gif)

## Look-alike domains

Domain monitoring watches certificate-transparency logs for certificates that imitate a domain you own,
scores each by edit distance, homoglyphs and brand affixes, and has the configured LLM review it. The
verdicts below are fixed sample text, not model output.

![Two suspected phishing domains for acme.example, with the AI's verdict and reasoning, and Confirm and Dismiss buttons](images/domain-monitor-dark.png)

## GitHub workflows that can reach AWS

A workflow that can assume a cloud role through OIDC is a path from a repository into the account.
This query returns each repository's workflows, the role they federate into, any role that role can
escalate to, and the token scopes the workflow's jobs request.

Vulngraph also checks GitHub OIDC trust policies and scores CI-to-cloud workflows using graph context,
including repository fork status (`is_fork`). Workflow ownership can come from the parent repository's
`CODEOWNERS` rules.

```cypher
MATCH (repo:Repo)-[w:GitHubWorkflow]->(wf:Asset)
MATCH (wf)-[f:FederatedAccessAsset]->(role:IamRole)
OPTIONAL MATCH (role)-[e:CanEscalateTo]->(adm:IamRole)
OPTIONAL MATCH (wf)-[t:GitHubWorkflowToken]->(scope:Asset)
RETURN repo, w, wf, f, role, e, adm, t, scope
```

![Clip: the query typed into the Graph page and run; the result shows acme-corp/community-tools, its review workflow, the acme-web role it federates into, the acme-ec2-admin role beyond it and the workflow's two token scopes](images/clip-github-dark.gif)

## An agent fixes a finding, with a person deciding

Connect Claude Code (or any MCP client) with OAuth, approve it on the consent page with admin access,
and ask it to handle the web server from the first walkthrough: `acme-web-1`, whose security group
`acme-web` opens SSH (port 22) to `0.0.0.0/0`. No LLM is needed on the Vulngraph side. The calls go like
this with a connector set up for remediation; the demo connector cannot run changes, so on the demo
`propose_fix` is refused with the reason and the steps after it do not happen.

1. The agent reads the evidence: `investigate_resource` on `acme-web-1`, then `run_cypher` for what
   reaches it and what it reaches.
2. It proposes the fix: `propose_fix` with the finding, the connector, the action `sg_rule_remove` and
   the rule to remove (`acme-web`, tcp 22, `0.0.0.0/0`), plus its reasoning. Vulngraph resolves the
   plan itself (the execution role, the security group, that it changes state) and returns it as
   `pending`.
3. It asks for a second opinion: `request_second_opinion`. Another connected agent sees the request in
   `get_agent_queue`, claims it and answers with `submit_review` (agree, disagree or needs changes).
4. A person decides on the Decisions page. The card leads with a plain sentence (in the recording,
   "Block all public access on bucket acme-public-reports"), then the executor's exact plan, which is
   what the person approves, and one line naming the connector, account and agent. The finding shows as
   a chip, the agent's reasoning and the review sit below, and the ids are under **Details**. The person
   who connected the agent cannot approve it; another admin can approve, deny or request changes with
   instructions.
5. The decision reaches the agent in `get_agent_queue`. On "changes requested" it calls `revise_proposal`.
   On approval it calls `execute_proposal`: Vulngraph checks the approval again, then runs the change once
   with an AWS session that can only revoke ingress rules on that group, for 15 minutes, and the proposal
   becomes `executed`.

Each step is in the audit trail as an `agent.*` event
([proposals and the agent queue](agent-access.md#proposals-and-the-agent-queue)).

The recording shows the same flow on a public bucket in a LocalStack AWS account. Vulngraph does not
open pull requests; if the fix is a code change, the agent makes it with its own access.
LocalStack does not enforce IAM policies, so the recording shows the call path, not the scoping.

![Claude Code proposes a fix through Vulngraph, and nothing changes yet. On the Decisions page the proposal reads Block all public access on bucket acme-public-reports, with its exact plan, the connector and the proposing agent, and Sam, a second admin, clicks Approve. The agent runs the approved proposal, which assumes a dedicated execution role with a per-action session policy in an AWS account emulated by LocalStack (LocalStack does not enforce IAM policies, so this shows the call path, not the scoping). The AWS CLI shows all four Block Public Access settings on, and after a sync from the Connectors page the critical finding is gone from the asset page. The ground rule that sends click-ops fixes through a second admin was declared for this demo. Sped up; the model's thinking time is cut](images/mcp-approve-and-fix-dark.gif)

## Decisions

Every proposal the agent makes is listed with its reason. A state-changing fix runs only after a
person approves it.

![Clip: the Decisions page filtered to escalated proposals, each with the action it proposes, why it was escalated and a Review button](images/clip-decisions-dark.gif)

## Posture and unknown controls

The Posture page says which clouds are assessed, then lists the failing controls first, each with its
failing checks, the resources they fail on and the fix. A control that cannot be assessed because the
data is missing is grouped apart with the reason and what unblocks it, never shown as passing, and the
controls for clouds with no connector are out of scope.

![Posture: AWS and GitHub assessed, Azure, GCP and Kubernetes out of scope; 5 failing, 1 passing and 4 not yet assessable of the 10 controls that apply, the failing ones first with their severity, resources and failing checks](images/compliance-dark.png)

![Clip: the Posture page with a failing control opened to its failing check and the resource it fails on, then the rest of the list](images/clip-posture-dark.gif)

## Disk scan results

This is a recording of the bundled demo estate, where the scanner reads a disk image bundled with Vulngraph and no
cloud snapshot. With disk scanning on for a connector, an EC2 instance that has no SSM inventory reports what its
boot disk gave:

```jsonc
// GET /api/assets/i-0acme00000000web1/disk-scan
{
  "asset_id": "i-0acme00000000web1",
  "state": "scanned",
  "volumes": [{
    "volume_ref": "demo-image-debian12", "snapshot_source": "bundled_image",
    "encrypted": false, "inventory_known": true, "cve_matchable_known": true,
    "package_count": 4, "observed_at": "2026-12-08T12:32:00Z"
  }]
}
```

![The Disk scan panel on acme-web-1: Scanned, 4 packages read from a bundled demo disk image](images/disk-scan-dark.png)

An instance whose connector has not opted in, or whose disk could not be read, says so instead, and its
volumes carry a `gap` and no package count. This is the demo's encrypted batch worker:

```jsonc
// GET /api/assets/i-0acme0000000batch1/disk-scan
{ "asset_id": "i-0acme0000000batch1", "state": "none", "gap": "encrypted_no_key",
  "volumes": [{ "volume_ref": "demo-image-encrypted", "snapshot_source": "bundled_image",
                "encrypted": true, "inventory_known": false,
                "cve_matchable_known": false, "gap": "encrypted_no_key", "package_count": 0,
                "observed_at": "2026-12-08T12:32:01Z" }] }
```

`not_enabled` and `none` are unknown, never "no vulnerabilities". The asset page shows the same thing in a
Disk scan panel. Setup is in [capabilities](capabilities.md#vm-disk-scanning).

![Clip: the demo connector's disk scan control, then the Disk scan panel of the scanned web server and of the encrypted batch worker](images/clip-diskscan-dark.gif)

### Try it on the demo estate

With the demo connector, disk scanning reads a bundled disk image with the same scanner and pipeline used for
cloud snapshots; no cloud snapshot is read. The web server `acme-web-1` has a readable Debian 12 disk and the batch
worker `acme-batch-1` an encrypted one, so one shows packages and the other shows a gap.

1. Set `DISK_SCAN_ENABLED=true` and `DISK_SCAN_ENVELOPE_KEY` (for example `openssl rand -base64 32`) on the worker
   and the scanner, and restart them ([configuration](configuration.md)).
2. Sign in as an admin, open **Settings → Connectors**, click **Configure disk scan** on the demo connector, choose
   **Existing snapshots (read only)**, type the confirmation sentence and save. The demo never offers snapshot
   creation. Nothing is turned on until you do this.
3. Wait for the next disk-scan plan (the worker plans once an hour), then click **Sync now** on the connector so
   the sync stamps the two VMs.
4. Open **Assets** in the sidebar, then **acme-web-1**. The Disk scan panel reads `Scanned`, 4 packages from a bundled demo
   disk image. `acme-batch-1` reads `Not scanned` with the `encrypted_no_key` gap, which is unknown, not clean. The
   web server's `libssl3` goes through the same OSV job as the demo's LiteLLM packages, which asks osv.dev, so
   its vulnerability findings appear after the next OSV sweep and need internet access. In this recording they
   appeared within a minute of the sync, for example `CVE-2024-4741 in libssl3 3.0.11-1~deb12u2`.

## Runtime events on a workload

The asset page of a Kubernetes workload lists what Falco and Tetragon reported for it: a summary of the rules by severity,
then per rule a card with the sensor, the severity when the sensor gave one, what happened in words, when it was last
seen, a strip of the hours it was active over the week and the newest sample's command line, pod, container, image and
node, most severe rule first. A card's "Details" button lists every field of the sample; the section shows three
rules until "Show all" is clicked. Each card also says on how many of the last 7 days the rule was seen. These are context for the
person reading; they never change a score. The bundled demo estate has no Kubernetes cluster, so these clips are not of the demo estate.

The three clips and two stills below show one small shop in a local Kubernetes test cluster (kind) that the
[Kubernetes connector](connecting.md#kubernetes) read, so the workloads, their internet exposure, permissions and findings
are what Vulngraph collected. The runtime alerts are sample events sent through Falcosidekick and Fluent Bit with the
configurations on the [runtime events](runtime-events.md) page; no sensor watched that cluster. The assistant's replies are
what the model returned in that take, with the wait for the model shortened; the two clips with the assistant also play
1.3 times faster than captured. The recording script repeats a take from the start when a step fails, and resets the marks first.

`payments-api` has an ingress whose address Kubernetes has not published, so the graph reports its internet exposure as
possible, not confirmed. It runs a privileged container on an old image and uses a service account bound to a cluster role
that reads secrets. `checkout` is internal, with no internet route, and has a note saying its release job opens a shell during
rollouts. A release replaces its pod, so the earlier days' shell events came from earlier pods of the same Deployment; Vulngraph
attributes them to the workload, which is why one rule shows several days. The times on the cards are in the viewer's time zone.

![Clip: the asset page of the payments-api deployment, then its Runtime events section with the critical Falco rule on top, one card's Details opened, then expanded with Show all to six rules from Falco and Tetragon, ending on the Blast radius panel](images/clip-runtime-dark.gif)

The first clip is the `payments-api` page: its details, then the Runtime events section with the critical rule first, the
activity strips, one card's Details and "Show all", and last the Blast radius panel, which for a workload shows what its pods
reach ("Through its 1 pod"). All its events are from today, so the cards say when they were first seen and carry no
several-days line.

![The Runtime events section of payments-api expanded to six rules: a critical Falco outbound connection to a command-and-control server, two Falco warnings for a read of /etc/shadow and a terminal shell, and three Tetragon cards for a file access, a connection to 203.0.113.9:80 and a curl process](images/runtime-events-dark.png)

### Asking about a signal

"Ask AI" on a card hands the signal to the assistant, which investigates the workload in the graph
([asking the assistant](runtime-events.md#asking-the-assistant-about-a-signal)).

![Clip: Ask AI on the critical Outbound Connection to C2 Servers rule of payments-api; the chat opens, the answer streams in and is read from the top: the shell, download, credential read and outbound connection in sequence, a possible but unconfirmed internet route, its image findings and the cluster role its service account holds, and the advice not to mark it expected](images/clip-runtime-ai-dark.gif)

In that take the answer lists the sequence on the pod, gives the internet route as "possible, not confirmed", names the image's
known-exploited finding and the cluster role its service account is bound to, and says: "Do not mark this expected."

### A person's decision

![Clip: the checkout deployment with its note, then the Runtime events section where the interactive-shell Tetragon rule is seen on four days and an agent's suggestion to mark it expected waits; Ask AI answers citing the note; then Edit and mark expected is chosen, the reason and expiry are changed and saved, and the card moves under the Expected divider](images/clip-runtime-expected-dark.gif)

On `checkout` the Tetragon rule `interactive-shell` is seen on four of the last seven days, and an agent suggested it as
expected through the MCP `mark_runtime_event_expected` tool; the suggestion, with who made it and when it expires, waits for a
person. The answer cites the note and says: "I can't do that myself, and the existing mark remains only a proposal until someone
does." The person then chooses "Edit and mark expected", writes their own reason, picks an expiry and saves. The card gets an
Expected chip, says who set it, and moves under the Expected divider
([marking a signal as expected](runtime-events.md#marking-a-signal-as-expected)).

![The Runtime events section of checkout after the mark was saved: the interactive-shell card with an Expected chip and the person's reason under an Expected (1) divider, with its several-days line and weekly activity strip](images/runtime-expected-dark.png)

## Bring your own scanner: submit a VM's packages

If your own agent scans the disk (so Vulngraph needs no snapshot permission), it submits the package list
with an `inventory`-scoped API key an admin created. Only the packages go in; Vulngraph matches the
vulnerabilities and decides whether to believe the list.

```sh
curl -sS -X PUT "$VULNGRAPH/api/assets/i-0abc123def456/package-inventory" \
  -H "Authorization: Bearer $INVENTORY_KEY" -H "Content-Type: application/json" \
  -d '{"os":{"id":"ubuntu","version_id":"22.04"},"observed_at":"2026-11-25T09:30:00Z",
       "scanner":{"name":"acme-agent","version":"1.4.2"},"complete":true,
       "packages":[{"name":"libssl3","version":"3.0.2-0ubuntu1.10","source_name":"openssl"}]}'
```

`"complete": false`, or a list older than 7 days, comes back with `inventory_known: false` and a `gap`: the VM
reads as unknown, not clean. The full field list, limits and the MCP tool are in
[bring your own agent](iam/byoa-inventory.md).

### Which workloads use a vulnerable digest, and which VMs only hold it?

Start with the exact package version on the finding and the digest from the image scan. A tag can move to a patched image. Use the digest for both reads. For an Asset-labelled service (ECS or Cloud Run), ask the agent to call `run_cypher` with the following query, substituting the observed digest.

```cypher
MATCH (w:Asset)-[:RunsImageAsset]->(img:Asset)
WHERE img.id = 'image/sha256:REPLACE_WITH_DIGEST'
RETURN w.id AS workload, img.id AS image
LIMIT 100
```

For Kubernetes, use `(w:K8sWorkload)-[:RunsImage]->(img:Asset)`. For disk inventory, change the first line to `MATCH (w:Asset)-[:HoldsImage]->(img:Asset)`. A disk match locates the cached digest on a VM. Its execution state remains unknown. An empty inventory read can also mean disk scanning is disabled, unsupported, stale, or incomplete. Check the connector and disk scan status before claiming absence.

The executable example uses parse-url 6.0.0 and its 6.0.1 patched twin for CVE-2022-2216, the CVE in CNAPPgoat’s AWS parse-url scenario, with both images sharing the same tag. It checks the package finding and both graph answers before and after the service moves to the patched digest. Run `go test ./internal/app/mcp -run '^TestAgentDistinguishesCachedVulnerableImageFromWorkloadUse$' -count=1`. The test uses local image files, a fixed advisory response, collected-observation fixtures, the native graph and the MCP JSON-RPC handler.
