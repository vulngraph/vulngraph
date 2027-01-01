import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { Card, Empty, ErrorNote } from "../components/ui";
import { ConfirmButton } from "../components/form";
import { copyText } from "../lib/clipboard";
import { errorMessage } from "../lib/api";
import { useDeleteOAuthClient, useIsAdmin, useOAuthClients, useOAuthGrants, useOAuthStatus, useRevokeOAuthGrant } from "../lib/queries";

// Mirrors every tool registered in internal/app/mcp — keep in lockstep when a
// tool is added, removed, or reworded. TestEveryMCPToolIsDocumented fails when
// a registered tool is missing here or from docs/agent-access.md.
const MCP_TOOLS = [
  { name: "get_context_bundle",   description: "One-call 6-layer security context bundle for a scope (lineage, exposure and IAM/OIDC trust, data and blast radius, active risk, ground rules and claims, and epistemic boundaries)." },
  { name: "trace_paths",          description: "Deterministic security path tracing (inbound exposure, outbound privilege, data and secrets, federation/SSO, or point-to-point) with lower-bound and coverage honesty." },
  { name: "check_assertions",     description: "Deterministic zero-LLM verification of security invariants (exposure, admin, privesc, encryption, KEV, must-fix, owner, OIDC subject constraints) returning pass, fail or unknown." },
  { name: "get_context_coverage", description: "Report what the inventory, connectors, Kubernetes coverage, knowledge, ownership and graph have measured, with account-scope restrictions." },
  { name: "diff_scope", description: "List recent inventory changes for scoped assets, including muted changes, with completeness and noise filtering." },
  { name: "graph_query",          description: "Answer a natural-language question about the asset graph: translates it to a query and runs it, returning matching assets + relationships." },
  { name: "get_asset_context",    description: "Asset details plus its blast radius (reachable assets, or what reaches it), and optionally its change history, for triaging an asset's vulnerabilities." },
  { name: "list_findings",        description: "List security findings with the Findings page filters (source, severity, resource, check, owner, environment, minimum score, must-fix, safe, resolved), sorted by score or detection time and paged with a cursor. Each row says whether it is suppressed or its exception expired." },
  { name: "get_findings_summary", description: "The counts the Findings and Home pages show: open findings in total, by severity, score band, owner and environment, plus how many have no score yet. Not available to a credential limited to some accounts." },
  { name: "get_asset_summary",    description: "The inventory counts the Assets page shows: total assets, by provider and by type. Not available to a credential limited to some accounts." },
  { name: "get_finding_context",  description: "Full context for one finding: the reasoning decision (action + rationale), blast radius, provenance, score-factor breakdown, and peer findings on the same resource." },
  { name: "list_skills",         description: "List the investigation skills this credential may load: name, description, source, version, digest, what each applies to, and whether the tools it needs are available. A skill is guidance for how to investigate; it grants no permission." },
  { name: "get_skill",           description: "Load one investigation skill by name (optionally pinned by digest): its procedure as markdown. Follow it as a method; the server still checks every tool call and a change still needs a person's approval." },
  { name: "get_compliance",       description: "Current control coverage with a per-framework passing/total rollup. framework=<id> returns that framework's requirements (unknown means incomplete evidence, never passing); list_frameworks=true lists every framework with its counts." },
  { name: "get_graph_stats",      description: "Node counts (assets, IAM roles, repos) in the security knowledge graph and whether the graph engine is ready, plus its state, build age and the worker's capacity (a limited worker means the graph may be behind)." },
  { name: "get_estate_overview", description: "A small precomputed picture of the estate for orientation: open findings, graph readiness, connectors, last day's changes and suppressions. Each section says whether it was measured; a section that was not is unknown, never zero." },
  { name: "search_knowledge",   description: "Search the claims a person declared (deployment repo, accountable team, reviewers, runbook, tracker, escalation, ground rule) by relation, subject and text, at most 20, each with how far to rely on it. A claim outside the credential's accounts is neither listed nor counted. Also read the vulngraph://knowledge/ground-rules resource first." },
  { name: "add_note",            description: "Record a short note (1–2000 characters) on an asset or a finding, expiring in 1–30 days. It is shown as unconfirmed until a person confirms it, and it is context only: it never changes a score or suppresses a finding. Admin only." },
  { name: "propose_knowledge",  description: "Propose a claim (deployment repo, accountable team, runbook, ...) with evidence: at least one asset or finding the credential can read. It is a lead until a person accepts it: only the proposing credential reads it back, and it expires within 30 days. The answer is the same whatever became of the proposal. Admin only." },
  { name: "mark_runtime_event_expected", description: "Suggest that one runtime rule on one workload is expected, with a reason, lapsing in 1–30 days. It is a suggestion a person must confirm: it never hides events and never changes a score. Admin only." },
  { name: "suppress_finding",     description: "Suppress a low-urgency finding with a reason and an expiry (1–30 days), after which it is triaged again. Refused for critical, must-fix, urgent or unscored findings. Admin only." },
  {
    name: "execute_action",
    description: "Execute a cloud remediation action on a read_write connector (sg_rule_remove, iam_key_disable, ec2_stop/start, s3_block_public, gcp_sa_key_disable, gcp_firewall_remove, azure_nsg_rule_remove). Admin only. Every real execution needs an approval_token minted by a different admin (POST /api/executor/approvals); without one only dry_run=true is accepted.",
  },
  { name: "propose_fix",          description: "Propose a cloud fix (same connector, action and params as execute_action) for a person to approve, deny or send back with changes. The executor resolves it first, so a fix that could not run is refused with the reason. Admin credentials only." },
  { name: "revise_proposal",      description: "Replace one of your open proposals with a new revision after a person or a reviewer asked for changes. Any approval of the old revision is void." },
  { name: "withdraw_proposal",    description: "Withdraw one of your open proposals." },
  { name: "get_proposal",         description: "One proposal with its plan, status, the person's decision and every second opinion on it." },
  { name: "list_my_proposals",    description: "Your proposals, newest first, optionally by status." },
  { name: "request_second_opinion", description: "Ask other agents connected to this endpoint (any, or one you name) to review your proposal before a person decides it. Their verdict and notes appear on the proposal." },
  { name: "submit_review",        description: "Give a second opinion (agree, disagree or needs_changes, with notes) on the proposal a review item you claimed is about." },
  { name: "get_agent_queue",      description: "Your queue: investigations people handed to agents, review requests for other agents' proposals, and decisions on your proposals, with when an approved one may run." },
  { name: "claim_work_item",      description: "Claim a queue item for 30 minutes so no other agent works on it; claim again to renew." },
  { name: "complete_work_item",   description: "Finish an item you claimed, with what you found or did, for a person to read." },
  { name: "release_work_item",    description: "Hand an item you claimed back to the queue." },
  { name: "execute_proposal",     description: "Carry out one of your proposals that a person approved, once, before the approval expires. The executor re-checks the approval and runs the change as the connector's execution identity (on AWS a 15-minute session limited to that action and resource; on GCP a 10-minute token). Admin credentials only." },
  { name: "plan_code_fix",       description: "Where and how to fix a finding in code, and who approves: the target repo and path with the evidence and declared claims behind them, the reviewers, the ground rules, the repo's observed review requirement, and the gate (pr_review: GitHub's review is the approval; vulngraph_approval: a person approves the plan first). Abstains with a reason when no repo and file is established. Read only; not available to a credential limited to some accounts." },
  { name: "propose_code_fix",     description: "File a code-fix plan for a person to approve when the gate is vulngraph_approval. The repo and path are the plan's, not yours. Approving it runs nothing: it lets you open the pull request with your own GitHub access. Admin credentials only." },
  { name: "link_pull_request",    description: "Record the pull request you opened. Vulngraph reads it through its own read-only GitHub App and refuses unless it is in the plan's repo, targets the default branch and changes the planned path. Vulngraph then tracks it to merged and to whether the resource changed. Admin credentials only." },
  { name: "report_incorrect",     description: "Report that one of Vulngraph's answers is wrong: the finding, asset or edge, what Vulngraph claims, what is true, and the evidence. It goes to one queue in this instance and changes no score, finding or suppression. Any signed-in role; rate-limited." },
  { name: "list_correctness_reports", description: "Correctness reports, newest first, by status and subject." },
  { name: "get_correctness_report", description: "One correctness report with its truth case, if pinned: the probe, its state (pending, passing, regressed) and its last scheduled run." },
  { name: "update_correctness_report", description: "Move a correctness report through its lifecycle (verifying, confirmed, refuted, fix_proposed with its code_fix proposal, fixed_pending_deploy). passing is only earned by an observed pass. Admin only." },
  { name: "pin_truth_case",       description: "Pin a confirmed report as a truth case: a probe from a fixed allowlist, a field, a predicate and the expected value, re-checked after each deploy and every 30 minutes. A probe that cannot read is unknown, never a pass. Admin only." },
  { name: "recheck_truth_cases",  description: "Run truth cases' probes now and return pass, fail or unknown for each. Read-only: it records nothing. Each case costs one token of a per-user budget, at most 10 a call." },
  { name: "list_truth_cases",     description: "Truth cases, oldest first, by state, each with its last scheduled run, and stale when a passing case's last 3 runs were unknown." },
  { name: "unpin_truth_case",     description: "Delete a truth case so it is no longer re-checked and its place under the 1,000-case cap is free. The report keeps its status. Admin only." },
  { name: "get_graph_schema",     description: "The graph schema to read before writing Cypher: query rules, labels and properties, traversable relationships with their direction, and worked examples. Optional label filter; format json for the full schema." },
  { name: "list_graph_examples",  description: "Worked Cypher examples to adapt or run (console catalogue and named queries, with their params), filtered by category or by words that must all appear." },
  { name: "run_cypher",           description: "Execute a read-only Cypher query against the security asset graph — precise graph pattern queries (privilege escalation paths, supply-chain exposure, blast radius, DNS chains) — or a worked example by id with its params." },
  { name: "validate_cypher",      description: "Check a Cypher query against the read-only guard and the graph schema without running it — unknown labels, relationships and properties, unloaded or reversed relationships, an unescaped `Group`, and flags compared to true/false, each with a hint." },
  { name: "investigate_resource", description: "Full investigation context for a resource (asset ID, IP, EC2 instance ID, ARN, or hostname): asset details, findings with signal scores and suppression standing, blast radius, graph neighborhood, and a summary. Use this first for a GuardDuty alert or any security alert." },
  { name: "get_alert_context",   description: "Graph context for a SIEM alert: pass any mix of IPs, ARNs (incl. assumed-role sessions), instance IDs, hostnames, emails, or namespace/name; each resolves to assets with a match type and confidence, plus exposure, blast radius, open findings (must-fix called out) and privilege-escalation evidence. Unresolved identifiers are reported, and known=false means not measured." },
  { name: "search_assets",       description: "Search for assets by IP, CIDR range, hostname, instance ID, ARN, image digest, package name@version, repository or free text, with the Assets page filters (type, provider, region, account, exposed, minimum score), paged with a cursor — returns matching assets with risk scores." },
  { name: "list_assets",         description: "The Assets page as a tool: the same search (IP, CIDR, ARN, digest, name@version, org/name, DNS name, text) and filters (kind, provider, accounts, regions, tags, owner, environment, exposure, KEV, must-fix, risk band, seen within, running) and sorts (risk, findings, name, last seen). Rows say what the search matched, the worst finding and why, the owner, and for a package or image where it is installed and whether it runs." },
  { name: "live_aws_describe",    description: "Query AWS live in real-time using a connector's credentials (describe_instance, describe_security_group, describe_load_balancer, list_role_policies, list_attached_role_policies, describe_bucket) in the resource's region. Returns fresh data, not cached scan results." },
  { name: "get_cloudtrail_events",description: "Recent CloudTrail API events for a resource or principal — what AWS API calls were made in the last N hours, including source_ip and principal_arn. Used for GuardDuty alert investigation." },
  { name: "list_connectors",      description: "List every connector (any provider, enabled or disabled): ID, type, name, enabled flag, mode, sync status, last sync as RFC 3339 and stale flags. Metadata only, never configuration or credentials. Open to any signed-in role." },
  { name: "request_security_group_refresh", description: "Request an audited AWS reread of one inventoried EC2 security group in its connector's home region, for checking a discrepancy against the inventory. Returns a refresh_id to poll with get_resource_refresh_status, or state busy when one is already running. It never submits replacement rules. Admin only." },
  { name: "request_connector_refresh", description: "Request an audited full inventory of one enabled cloud or Kubernetes connector, followed by estate-wide correlation and a worker graph sync. Use when a discrepancy needs the surrounding resources reread. Returns a refresh_id to poll with get_resource_refresh_status. Admin only." },
  { name: "get_resource_refresh_status", description: "Progress of a refresh requested with request_security_group_refresh or request_connector_refresh: its stage and state. worker_graph_ready confirms the worker graph synced after partial correlation; serving replicas may lag. Admin only." },
  { name: "get_disk_scan_status", description: "Whether and how a VM's disk was read by agentless disk scanning. With asset_id: state (scanned, not_enabled or none), a gap reason and the latest result per volume. Without it: the most recent disk scan runs. not_enabled and none mean the disk was not read: unknown, never no vulnerabilities. Read-only." },
  { name: "list_drift_analyses", description: "List the advisory LLM analyses of inventory drift batches (the changes on one connector since the last batch), newest first, over a lookback of up to 2160h and 1–200 results. scan_recommendation is recommended, not_needed or unknown; unknown means not analysed, never no scan needed." },
  { name: "get_decision_execution_audit", description: "Read a decision's execution audit, paged with next_cursor. Admin only; account-limited credentials are refused." },
  { name: "get_drift_analysis", description: "One drift batch analysis by batch_id: summary, per-asset changes, exposure judgement, and the scan recommendation with its reason and evidence. LLM-derived and advisory." },
  { name: "submit_package_inventory", description: "Submit the installed-package inventory of one existing VM, replacing the key's previous inventory for it. Needs an inventory-scoped API key, which can call only this tool. The inventory is facts, not findings: the server matches vulnerabilities itself, and complete=true counts only when observed_at is under 7 days old and the OS resolves to an advisory source." },
  { name: "get_identity_summary", description: "The identity census: distinct people (deduplicated across accounts), workload identities, roles by purpose and staleness, with what each figure excludes." },
  { name: "get_dspm_summary", description: "The data-security tiles: classified and sensitive stores, how sensitivity was reached, exposure, per-class counts and encryption at rest with its coverage, so a percentage can be read against how much was measured." },
  { name: "get_cost_summary", description: "Everything the Cost page shows: billed spend, idle-resource savings (paged, with a count that is a floor when truncated), cost collection status per connector (why a cost view is empty) and the cost-bearing resources at risk; for one connector, its anomalies and daily spend." },
  { name: "get_llm_usage", description: "This month's LLM spend by purpose and model, and the budgets; says plainly when no budget is configured (0 means unlimited). Admin only." },
  { name: "get_cost_security_anomalies", description: "AWS spend that suggests compromise: Amazon Bedrock spend with no baseline, spiking or in an unused region (LLMjacking), and EC2 instance spend that spikes, runs a new GPU or large instance family, or runs in an unused region (cryptomining). Says per connector and account what could not be judged and why; each anomaly is also an aws_cost_anomaly finding." },
  { name: "get_decisions_summary", description: "Whole-trail aggregates of the agent decision trail: outcomes, quick wins, action classes, confidence bands and repeatedly escalated findings." },
  { name: "list_decisions", description: "One page of the agent decision trail, newest first, with each decision's target finding resolved, narrowed by target, outcome or action class; pass next_cursor back as cursor for the next page. Read only." },
  { name: "get_review_queue", description: "The decisions awaiting a person's verdict, with Home's verdict count, blast radius and confidence, one page at a time, saying when its scan of pending decisions was cut. Read only: it cannot approve, deny or resolve anything." },
  { name: "list_drift_events", description: "Inventory changes within a lookback window, newest first, by kind and up to an until time, with returned (the events listed), truncated/count_at_least flags and a cursor for the next page, so a cut list is never read as the whole window." },
  { name: "summarize_drift", description: "The Drift page's view: changes in a window grouped by kind, asset type, account, region and name pattern, with exact totals, per-kind and per-filter counts, findings and worst score per group, and how many changes a mute hides. Filters by provider, account, region, type, findings, exposure and text; flat view and group members page with offset. Read only." },
  { name: "list_drift_mutes", description: "The Drift view's mute rules, expired ones included. A mute hides changes from the Drift view only, never a finding, score or alert. Read only." },
  { name: "mute_drift", description: "Hide routine changes of an asset type from the Drift view, optionally narrowed by kind, provider, account, region and one name field: an exact name, a row's mask (digits and ids only, never a glob) or a glob you type, for up to 365 days (30 by default). A mute without a kind never hides a new exposure; one of new exposures needs an account and an explicit confirmation. dry_run says how many current changes it would hide. The view keeps counting what it hides. Admin only." },
  { name: "unmute_drift", description: "Remove a Drift view mute rule, so the changes it hid show again. Admin only." },
  { name: "list_suppressions", description: "Suppressions with who, why and expiry, optionally only active, expiring (within 14 days) or expired ones. Read only." },
  { name: "list_finding_clusters", description: "Findings grouped by check, worst score first (the grouped Findings view), with the true number of checks, a truncated flag and a cursor for the next page. Optional source. Read only." },
  { name: "get_finding_belief", description: "The adjudicator's current belief on one finding: claim, severity, confidence, status, provenance and cited evidence. A finding with no belief is an error, never a clean verdict." },
  { name: "list_intel_domains", description: "The domains monitored for lookalikes. Read only." },
  { name: "list_phishing_candidates", description: "Lookalike domains found for the monitored domains, by status (pending, confirmed, dismissed or auto_dismissed), with the true total. The AI verdict is advisory; only an admin confirms or dismisses." },
  { name: "list_notes", description: "Unexpired notes and declared claims, by subject, by relation or all claims, paged. Context, never authority: proposed means unconfirmed, and use says how far to rely on a claim." },
  { name: "list_note_suggestions", description: "Account claims an account's own IaC supports, with coverage and exceptions, and the accounts that could not be read. Leads for a person to confirm. Admin only." },
  { name: "get_note_gaps", description: "Where agents asked for an asset's fix location and nothing answered, with the suggestion if one fits. Admin signed-in session only." },
  { name: "list_saved_queries", description: "The saved Cypher queries with schedule and newest run outcome. Lists only: run one by passing its cypher to run_cypher." },
  { name: "get_policy", description: "The autonomy policy: the suggestion threshold and the mode of each action class. Read only." },
  { name: "list_kev_additions", description: "The CISA KEV catalogue's newest additions, with how many open findings each had when it appeared. Read only." },
  { name: "get_ownership_settings", description: "Settings → Ownership: the owner tag keys resolution reads and the alias groups that fold labels into one team. Read only." },
];

export function MCPSection() {
  const [copied, setCopied] = useState<string | null>(null);
  const [clientTab, setClientTab] = useState<"opencode" | "claude" | "cursor" | "jsonrpc">("opencode");
  const oauthStatus = useOAuthStatus();
  const oauth = oauthStatus.data?.enabled === true;
  const origin = window.location.origin;
  const mcpUrl = `${origin}/api/mcp`;

  function copy(text: string, key: string) {
    void copyText(text).then((ok) => {
      if (!ok) return;
      setCopied(key);
      setTimeout(() => setCopied(null), 1800);
    });
  }

  const opencodeConfig = JSON.stringify({
    $schema: "https://opencode.ai/config.json",
    mcp: {
      servers: {
        vulngraph: {
          type: "remote",
          url: mcpUrl,
          headers: {
            Authorization: "Bearer <your API key>",
          },
        },
      },
    },
  }, null, 2);

  const claudeCodeOAuth = `claude mcp add --transport http vulngraph ${mcpUrl}`;
  const cursorOAuthConfig = JSON.stringify({ mcpServers: { vulngraph: { url: mcpUrl, type: "http" } } }, null, 2);

  const claudeConfig = JSON.stringify({
    mcpServers: {
      graph: {
        command: "npx",
        args: ["-y", "mcp-remote", mcpUrl, "--header", "Authorization:Bearer <your API key>"],
        env: {},
      },
    },
  }, null, 2);

  const cursorConfig = JSON.stringify({
    mcpServers: {
      graph: {
        url: mcpUrl,
        type: "http",
        headers: {
          Authorization: "Bearer <your API key>",
        },
      },
    },
  }, null, 2);

  const jsonRpcSample = `curl -X POST ${mcpUrl} \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer <your API key>" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`;

  return (
    <div>
      <h2 className="mb-3 font-display text-sm text-text">
        MCP — connect LLMs to your data
      </h2>
      <Card>
        <p className="mb-3 text-[11px] leading-relaxed text-text-2">
          Vulngraph exposes a{" "}
          <span className="font-mono text-teal">JSON-RPC 2.0</span> Model Context Protocol server at{" "}
          <button
            onClick={() => copy(mcpUrl, "url")}
            className="font-mono text-teal hover:underline"
          >
            {mcpUrl}
          </button>
          <span className="ml-1 inline-block w-14 text-[11px] text-emerald">{copied === "url" ? "copied" : ""}</span>
          . Connect OpenCode, Claude, Cursor, or any MCP-compatible client to query your security data in plain language.{" "}
          {oauth ? (
            <>
              A client that supports MCP OAuth only needs the URL: it sends you to a consent page, where you choose
              its access. Otherwise mint an API key
            </>
          ) : (
            <>Mint an API key</>
          )}{" "}
          under Settings → Access → API Keys and substitute it for{" "}
          <span className="font-mono text-teal">&lt;your API key&gt;</span> below.
          {oauthStatus.data?.enabled === false && (
            <>
              {" "}MCP OAuth is off on this deployment; an admin turns it on by setting{" "}
              <span className="font-mono text-teal">MCP_OAUTH_ISSUER</span>.
            </>
          )}
        </p>

        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded border border-border-subtle/80 bg-surface px-3 py-2 text-[11px]">
          <span className="text-text-3">Need credentials? Generate an API key for your MCP client:</span>
          <Link
            to="/settings"
            search={{ sub: "apikeys" }}
            className="font-medium text-teal hover:underline"
          >
            Mint MCP key →
          </Link>
        </div>

        {oauthStatus.isError && (
          <ErrorNote message={`Could not read whether MCP OAuth is enabled: ${errorMessage(oauthStatus.error)}`} />
        )}

        {oauth && (
          <div className="mb-2 text-[11px] uppercase tracking-wide text-text-3">With OAuth (you approve the client in the browser)</div>
        )}
        <div className="mb-2 text-[11px] uppercase tracking-wide text-text-3">With an API key</div>

        {/* Compact client configuration selector */}
        <div className="mb-3">
          <div role="tablist" aria-label="MCP client configurations" className="mb-3 flex border-b border-border-subtle gap-1">
            <button
              type="button"
              role="tab"
              aria-selected={clientTab === "opencode"}
              onClick={() => setClientTab("opencode")}
              className={`border-b-2 px-3 py-1.5 text-xs font-medium transition-colors ${
                clientTab === "opencode" ? "border-teal text-text" : "border-transparent text-text-3 hover:text-text-2"
              }`}
            >
              OpenCode
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={clientTab === "claude"}
              onClick={() => setClientTab("claude")}
              className={`border-b-2 px-3 py-1.5 text-xs font-medium transition-colors ${
                clientTab === "claude" ? "border-teal text-text" : "border-transparent text-text-3 hover:text-text-2"
              }`}
            >
              Claude Desktop
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={clientTab === "cursor"}
              onClick={() => setClientTab("cursor")}
              className={`border-b-2 px-3 py-1.5 text-xs font-medium transition-colors ${
                clientTab === "cursor" ? "border-teal text-text" : "border-transparent text-text-3 hover:text-text-2"
              }`}
            >
              Cursor
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={clientTab === "jsonrpc"}
              onClick={() => setClientTab("jsonrpc")}
              className={`border-b-2 px-3 py-1.5 text-xs font-medium transition-colors ${
                clientTab === "jsonrpc" ? "border-teal text-text" : "border-transparent text-text-3 hover:text-text-2"
              }`}
            >
              JSON-RPC
            </button>
          </div>

          {clientTab === "opencode" && (
            <div className="space-y-3">
              <ConfigSnippet
                label="OpenCode config (opencode.json)"
                value={opencodeConfig}
                copied={copied === "opencode"}
                onCopy={() => copy(opencodeConfig, "opencode")}
              />
            </div>
          )}

          {clientTab === "claude" && (
            <div className="space-y-3">
              <ConfigSnippet
                label="Claude Desktop (macOS: ~/Library/Application Support/Claude/claude_desktop_config.json — Windows: %APPDATA%\Claude\claude_desktop_config.json)"
                value={claudeConfig}
                copied={copied === "claude"}
                onCopy={() => copy(claudeConfig, "claude")}
              />
              {oauth && (
                <div>
                  <div className="mb-1 text-[11px] uppercase tracking-wide text-text-3">Or with OAuth (Claude Code)</div>
                  <ConfigSnippet
                    label="Claude Code CLI"
                    value={claudeCodeOAuth}
                    copied={copied === "claude-code"}
                    onCopy={() => copy(claudeCodeOAuth, "claude-code")}
                  />
                </div>
              )}
            </div>
          )}

          {clientTab === "cursor" && (
            <div className="space-y-3">
              <ConfigSnippet
                label="Cursor with API key (.cursor/mcp.json)"
                value={cursorConfig}
                copied={copied === "cursor"}
                onCopy={() => copy(cursorConfig, "cursor")}
              />
              {oauth && (
                <div>
                  <div className="mb-1 text-[11px] uppercase tracking-wide text-text-3">Or with OAuth</div>
                  <ConfigSnippet
                    label="Cursor OAuth (.cursor/mcp.json)"
                    value={cursorOAuthConfig}
                    copied={copied === "cursor-oauth"}
                    onCopy={() => copy(cursorOAuthConfig, "cursor-oauth")}
                  />
                </div>
              )}
            </div>
          )}

          {clientTab === "jsonrpc" && (
            <div className="space-y-3">
              <ConfigSnippet
                label="Raw JSON-RPC 2.0 curl sample (HTTP POST)"
                value={jsonRpcSample}
                copied={copied === "jsonrpc"}
                onCopy={() => copy(jsonRpcSample, "jsonrpc")}
              />
            </div>
          )}
        </div>

        {oauth && (
          <>
            <ConnectedClients />
            <RegisteredClients />
          </>
        )}

        <div className="border-t border-border-subtle pt-3">
          <div className="mb-2 text-[11px] uppercase tracking-wide text-text-3">Available tools</div>
          <div className="grid grid-cols-1 gap-1.5 md:grid-cols-2">
            {MCP_TOOLS.map((t) => (
              <div key={t.name} className="rounded border border-border-subtle bg-bg/40 px-2.5 py-1.5">
                <div className="font-mono text-[11px] text-teal">{t.name}</div>
                <div className="mt-0.5 text-[11px] leading-relaxed text-text-3">{t.description}</div>
              </div>
            ))}
          </div>
        </div>
      </Card>
    </div>
  );
}

function ConfigSnippet({ label, value, copied, onCopy }: { label: string; value: string; copied: boolean; onCopy: () => void }) {
  return (
    <div>
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="text-[11px] text-text-3">{label}</span>
        <button onClick={onCopy} className="w-10 shrink-0 text-right text-[11px] text-teal hover:underline">
          {copied ? "✓" : "copy"}
        </button>
      </div>
      <pre className="overflow-auto rounded border border-border-subtle bg-bg p-2 font-mono text-[11px] leading-relaxed text-text-2">{value}</pre>
    </div>
  );
}

// ConnectedClients lists the MCP clients connected through OAuth (yours; an
// admin can show everyone's) with a disconnect. Rendered only while MCP OAuth
// is on, so a failed read is a real failure and is shown.
function ConnectedClients() {
  const isAdmin = useIsAdmin();
  const [all, setAll] = useState(false);
  const { data, error, isLoading } = useOAuthGrants(all);
  const revoke = useRevokeOAuthGrant();
  if (isLoading) return null;
  if (error) return <ErrorNote message={`Connected clients could not be read: ${errorMessage(error)}`} />;
  const grants = data?.items ?? [];
  return (
    <div className="mb-4 border-t border-border-subtle pt-3">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-[11px] uppercase tracking-wide text-text-3">Connected clients</span>
        {isAdmin && (
          <label className="flex items-center gap-1.5 text-[11px] text-text-3">
            <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> everyone's
          </label>
        )}
      </div>
      {revoke.isError && <ErrorNote message={(revoke.error as Error).message} />}
      {grants.length === 0 && <Empty message="No MCP client is connected through OAuth." />}
      {grants.map((g) => (
        <div key={g.id} className="flex items-start justify-between gap-3 border-b border-border-subtle/40 py-2 last:border-0">
          <div className="min-w-0 text-[11px] text-text-2">
            <div className="text-xs text-text">{g.client_name}</div>
            <div className="text-text-3">
              {g.role} · connected {new Date(g.created_at).toLocaleDateString()}
              {g.last_used_at ? ` · last used ${new Date(g.last_used_at).toLocaleString()}` : " · never used"}
              {g.allowed_tools && ` · tools: ${g.allowed_tools.join(", ")}`}
              {g.allowed_accounts && ` · accounts: ${g.allowed_accounts.join(", ")}`}
            </div>
          </div>
          <ConfirmButton
            className="flex-shrink-0"
            label="disconnect"
            verb="disconnect"
            onConfirm={() => revoke.mutate(g.id)}
            isPending={revoke.isPending && revoke.variables === g.id}
          />
        </div>
      ))}
    </div>
  );
}

// RegisteredClients is the client registry, for an admin: every client that
// registered itself, with a remove that also disconnects everyone using it.
// Registration is open, so this is where junk registrations filling the
// registry are cleared. Rendered only while MCP OAuth is on.
function RegisteredClients() {
  const isAdmin = useIsAdmin();
  const { data, error, isLoading } = useOAuthClients(isAdmin);
  const remove = useDeleteOAuthClient();
  if (!isAdmin || isLoading) return null;
  if (error) return <ErrorNote message={`Registered clients could not be read: ${errorMessage(error)}`} />;
  const clients = data?.items ?? [];
  return (
    <div className="mb-4 border-t border-border-subtle pt-3">
      <div className="mb-2 text-[11px] uppercase tracking-wide text-text-3">Registered clients ({clients.length})</div>
      {remove.isError && <ErrorNote message={(remove.error as Error).message} />}
      {clients.length === 0 && <Empty message="No MCP client has registered." />}
      {clients.map((c) => (
        <div key={c.id} className="flex items-start justify-between gap-3 border-b border-border-subtle/40 py-2 last:border-0">
          <div className="min-w-0 text-[11px] text-text-2">
            <div className="text-xs text-text">{c.client_name}</div>
            <div className="break-all font-mono text-text-3">{c.redirect_uris.join(" ")}</div>
            <div className="text-text-3">
              registered {new Date(c.created_at).toLocaleString()} · {c.live_grants} connected · {c.pending_requests} pending
            </div>
          </div>
          <ConfirmButton
            className="flex-shrink-0"
            label="remove"
            verb="remove"
            onConfirm={() => remove.mutate(c.id)}
            isPending={remove.isPending && remove.variables === c.id}
          />
        </div>
      ))}
    </div>
  );
}
