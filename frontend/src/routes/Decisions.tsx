import { useState } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { Bot, Search, X } from "lucide-react";
import type { Decision } from "../lib/api";
import { useAgentProposals, useAgentWorkItems, useClaimProposals, useDecisionsInfinite, useDecisionsSummary, useIsAdmin, useQueue } from "../lib/queries";
import { Button, ErrorNote, Loading, PageHeader } from "../components/ui";
import { DecisionDetailPanel, parseAuditDetail } from "../components/DecisionDetailPanel";
import { AgentProposals, AgentQueue } from "../components/AgentWork";
import { SafetyBadge, FixLocationLine, type FixLocation } from "../components/SafetyBadge";
import {
  ACTION_CLASSES,
  ActionClassLegend,
  ActionIcon, PatternGroupCard, QueueCard, TONE_CLASSES, actionTone, labelAction, queueVerdicts, tierQueue,
  getRiskBand, type RiskFilterBand,
} from "../components/queue";
import { timeAgo as timeAgoBase, shortenId } from "../lib/format";
import { findingsListSearch } from "../lib/findingLinks";
import { BLAST_ZERO_FLOOR } from "../lib/blastFloor";
import { CONFIDENCE_BAND_TITLE, CONFIDENCE_REASON_META, OUTCOME_META, confidenceText } from "../lib/actions";
import { CampaignCards } from "../components/CampaignCards";

const timeAgo = (iso?: string) => timeAgoBase(iso, "ago");

// Copy for DecisionsSummary.escalation_reasons — an open set. A key not
// listed here still renders (humanized key), just without the extra title.
const ESCALATION_REASON_META: Record<string, { label: string; title?: string }> = {
  policy_blocked: {
    label: "destructive, low confidence",
    title: "A destroy/isolate proposal the gate escalated — review it directly",
  },
  verification_concern: {
    label: "failed verification",
    title: "CoVe raised a concern that forced escalation",
  },
  insufficient_confidence: {
    label: "need more evidence",
    title: "Deny these, or run their fixes, to teach the agent — more evidence makes similar proposals park for approval instead of escalating",
  },
};

// DecisionDetail is the shape of AuditEvent.Details JSON written by auditFor()
// in respond/service.go. Rationale is NOT written to the audit trail — it lives
// in reasoncache. This type matches what is actually on the wire.
type DecisionDetail = {
  action_class?: string;
  summary?: string;
  confidence_band?: string;
  blast_radius?: number;
  // blast_radius_known: false means the walk that produced blast_radius
  // failed, so the 0 in blast_radius is unknown, not a measurement.
  blast_radius_known?: boolean;
  // blast_radius_lower_bound: true means blast_radius is a floor ("at least N").
  blast_radius_lower_bound?: boolean;
  cove_concerns?: string[];
  safety_band?: string;
  fix_location?: FixLocation;
  outcome?: string;
};

function parse(details?: string): DecisionDetail {
  return parseAuditDetail<DecisionDetail>(details);
}

export function Decisions() {
  const navigate = useNavigate();
  const search = useRouterState({ select: (s) => s.location.search as Record<string, unknown> });
  const [outcome, setOutcome] = useState(() => typeof search.outcome === "string" ? search.outcome : "");
  const queueView = search.tab === "queue" || (!search.tab && !outcome && !search.outcome);
  const setView = (queue: boolean) => void navigate({
    to: "/decisions", search: { ...search, tab: queue ? "queue" : "log" } as Record<string, string>, replace: true,
  });
  const [actionClass, setActionClass] = useState("");
  const [scanCursors, setScanCursors] = useState<string[]>([""]);
  const changeActionClass = (value: string) => {
    setActionClass(value);
    setScanCursors([""]);
  };
  const [showLegend, setShowLegend] = useState(false);
  const [hotspotsExpanded, setHotspotsExpanded] = useState(false);
  const [selectedDecision, setSelectedDecision] = useState<Decision | null>(null);
  const isAdmin = useIsAdmin();
  const firstQueue = useQueue(actionClass);
  const queue = useQueue(actionClass, scanCursors[scanCursors.length - 1]);
  const queueItems = queue.data?.items ?? [];
  // The unfiltered queue for the banner, so it matches Home whatever action
  // class the list below is narrowed to.
  const allQueue = useQueue();
  const agentProposals = useAgentProposals("pending");
  const agentWorkItems = useAgentWorkItems("open,claimed");
  const [agentWorkExpanded, setAgentWorkExpanded] = useState(false);

  const pendingProposalsCount = agentProposals.data?.items.length ?? 0;
  const agentQueueCount = (agentWorkItems.data?.items ?? []).filter((w) => w.kind !== "proposal_decided").length;
  const hasAgentItems = pendingProposalsCount > 0 || agentQueueCount > 0;
  const showAgentWork = hasAgentItems || agentWorkExpanded || agentProposals.isLoading || agentWorkItems.isLoading || agentProposals.isError || agentWorkItems.isError;

  const [riskBand, setRiskBand] = useState<RiskFilterBand>("all");
  const [actionable, setActionable] = useState(false);
  const [queueViewMode, setQueueViewMode] = useState<"cluster" | "campaign">("cluster");
  const [sortBy, setSortBy] = useState<"risk" | "findings" | "unlocks" | "newest">("risk");
  const [searchQuery, setSearchQuery] = useState("");

  const queued = queueVerdicts(allQueue.data?.items ?? []);
  const badgeCount = queued.proposals + (agentProposals.data?.items.length ?? 0);
  const badgeReady = !allQueue.isLoading && !agentProposals.isLoading && (allQueue.isSuccess || agentProposals.isSuccess);
  const badgeIncomplete = (allQueue.isError || agentProposals.isError)
    || Boolean(allQueue.data?.truncated || allQueue.data?.total_lower_bound || allQueue.data?.next_cursor || agentProposals.data?.truncated);
  // outcome/actionClass are passed straight to the backend — needs_action and
  // safe_to_fix are not raw outcome values, but the backend accepts both as
  // derived groupings. They must not be computed client-side over whatever
  // page happens to be loaded: a filtered-but-truncated list is
  // indistinguishable from "there really are only N of these".
  // Action-class ANDs with outcome server-side too — "show me every
  // isolate/destroy decision regardless of how it resolved" is a different
  // question from "show me what's escalated".
  const { data, isLoading, isError, error, fetchNextPage, hasNextPage, isFetchingNextPage } =
    useDecisionsInfinite({ outcome, actionClass });
  const items = data?.pages.flatMap((p) => p.items) ?? [];

  // Banner/hotspot numbers come from /api/decisions/summary — whole-trail
  // aggregates computed server-side. They must never be folded from `items`,
  // which only holds the pages the user happened to load.
  const summaryQuery = useDecisionsSummary();
  const summary = summaryQuery.data;
  const counts = {
    parked_for_approval: summary?.parked_for_approval ?? 0,
    escalated: summary?.escalated ?? 0,
  };
  const actionClassCounts = summary?.action_classes ?? {};
  const quickWins = summary?.quick_wins ?? 0;
  const uniqueResources = summary?.unique_resources ?? 0;
  const hotspots = (summary?.hotspots ?? []).map((h) => {
    const key = h.target_resource || h.target_id;
    return [key, { findingId: h.target_id, title: h.target_title || shortenArn(key), count: h.count, latest: h.latest }] as const;
  });
  // Escalation reasons — never collapse to one blanket "needs more evidence"
  // message. policy_blocked decisions (destroy/isolate the gate escalated)
  // need a direct review, so telling the user to approve-to-teach is
  // misleading for them; verification_concern and insufficient_confidence are genuinely
  // different failure modes too. Unknown keys still render (humanized),
  // never dropped.
  //
  // pattern_denied is deliberately NOT in this list: it is recorded on
  // suppressed_by_verdict decisions, which are the opposite of "needs a human"
  // — a human already ruled on that pattern. Folding it in here would file
  // answered questions under unanswered ones on a governance dashboard.
  const escalationReasons = Object.entries(summary?.escalation_reasons ?? {})
    .filter(([key, n]) => n > 0 && key !== "pattern_denied")
    .sort((a, b) => b[1] - a[1]);
  // Most insufficient_confidence escalations on a new install are a cold
  // start: the ledger has no outcome yet for their key. Say so, so the count
  // does not read as an alarm about the plans.
  const coldStart = summary?.cold_start_escalations ?? 0;
  const escalationReasonParts = escalationReasons.map(([key, n]) => ({
    key,
    text:
      `${n} ${ESCALATION_REASON_META[key]?.label ?? key.replace(/_/g, " ")}` +
      (key === "insufficient_confidence" && coldStart > 0 ? ` (${coldStart} ${CONFIDENCE_REASON_META.cold_start.label})` : ""),
    title:
      key === "insufficient_confidence" && coldStart > 0
        ? `${CONFIDENCE_REASON_META.cold_start.title} ${ESCALATION_REASON_META[key]?.title ?? ""}`.trim()
        : ESCALATION_REASON_META[key]?.title,
  }));
  // Say how many escalations the reasons cover — if any escalation lacks a
  // reason, the counts would otherwise read as a breakdown of all N and
  // quietly fail to add up.
  const reasonsCovered = escalationReasons.reduce((n, [, count]) => n + count, 0);
  const alreadyRuled = summary?.suppressed_by_verdict ?? 0;
  // The tab opens the live queue in the action class picked below, so it
  // counts that queue's proposals, not the all-time escalations on the trail.
  // Unknown until the queue loads, so no count rather than a guess, and a
  // floor ("N+") when the queue's scan was cut.
  const needsAction = firstQueue.data
    ? `${queueVerdicts(firstQueue.data.items).proposals.toLocaleString()}${firstQueue.data.truncated ? "+" : ""}`
    : undefined;

  const riskBandCounts = {
    all: queueItems.length,
    page: queueItems.filter((q) => getRiskBand(q) === "page").length,
    high: queueItems.filter((q) => getRiskBand(q) === "high").length,
    pipeline: queueItems.filter((q) => getRiskBand(q) === "pipeline").length,
    monitor: queueItems.filter((q) => getRiskBand(q) === "monitor").length,
  };

  let filteredQueue = queueItems;
  if (actionable) filteredQueue = filteredQueue.filter((q) => getRiskBand(q) === "unscored" || q.worst_score >= 61);
  if (riskBand !== "all") {
    filteredQueue = filteredQueue.filter((q) => getRiskBand(q) === riskBand);
  }
  if (searchQuery.trim()) {
    const q = searchQuery.toLowerCase().trim();
    filteredQueue = filteredQueue.filter((item) => {
      if (item.title?.toLowerCase().includes(q)) return true;
      if (item.check_id?.toLowerCase().includes(q)) return true;
      if (item.summary?.toLowerCase().includes(q)) return true;
      if (item.sample_targets?.some((t) => t.toLowerCase().includes(q))) return true;
      return false;
    });
  }

  const scanWindowIncomplete = scanCursors.length > 1 || Boolean(queue.data?.truncated || queue.data?.total_lower_bound || queue.data?.next_scan_cursor) || (queue.data?.decisions_read ?? 0) < (queue.data?.decisions_total ?? 0);
  const highCount = queueItems.filter((q) => getRiskBand(q) !== "unscored" && q.worst_score >= 61).length;
  const lowCount = queueItems.filter((q) => getRiskBand(q) !== "unscored" && q.worst_score < 61).length;
  // Keep pattern members in the same safety tier, but rank groups and individual
  // clusters together across tiers according to the selected metric.
  const sortedQueue = tierQueue(filteredQueue).flatMap(({ grouped, singles }) => [
    ...grouped.map((group) => ({ group, isGroup: true })),
    ...singles.map((item) => ({ group: [item], isGroup: false })),
  ]).sort((a, b) => {
    const stats = (group: typeof filteredQueue) => ({
      risk: Math.max(...group.map((q) => q.worst_score)),
      findings: group.reduce((n, q) => n + q.count, 0),
      unlocks: group.reduce((n, q) => n + (q.unlocks ?? 0), 0),
      newest: Math.max(...group.map((q) => new Date(q.decided_at).getTime() || 0)),
    });
    const x = stats(a.group), y = stats(b.group);
    return y[sortBy] - x[sortBy] || y.risk - x.risk || y.findings - x.findings;
  });

  return (
    <div>
      <PageHeader
        title="Inbox"
        subtitle="Review what needs your input: proposed fixes, knowledge confirmations and risk verdicts, plus decision history."
      />

      {/* View switcher */}
      <div role="tablist" aria-label="Decisions views" className="-mx-1 mb-4 flex gap-1 border-b border-border-subtle">
        <button
          type="button"
          role="tab"
          aria-selected={queueView}
          onClick={() => setView(true)}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            queueView
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          Approval Queue
          {badgeReady && (badgeCount > 0 || (badgeIncomplete && (allQueue.isSuccess && (allQueue.data.truncated || allQueue.data.total_lower_bound || !!allQueue.data.next_cursor) || Boolean(agentProposals.data?.truncated)))) && (
            <span title="Decision proposals and pending agent fix proposals" className="ml-1.5 rounded-full bg-red/10 px-1.5 py-0.5 text-[10px] font-semibold text-red">
              {badgeCount}{badgeIncomplete ? "+" : ""}
            </span>
          )}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={!queueView}
          onClick={() => setView(false)}
          className={`border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            !queueView
              ? "border-teal text-text"
              : "border-transparent text-text-3 hover:text-text-2"
          }`}
        >
          Decision Log
        </button>
      </div>

      {/* Queue View — approval queue free of historical log spam */}
      {queueView && (
        <div>
          {isAdmin && <KnowledgeProposals />}
          {/* Agent proposals & agent queue */}
          {showAgentWork ? (
            <div className="mb-4">
              {!hasAgentItems && !agentProposals.isLoading && !agentWorkItems.isLoading && !agentProposals.isError && !agentWorkItems.isError && (
                <div className="mb-2 flex justify-end">
                  <button
                    type="button"
                    onClick={() => setAgentWorkExpanded(false)}
                    className="text-[11px] text-text-3 hover:text-text-2"
                  >
                    Collapse agent work ▴
                  </button>
                </div>
              )}
              {hasAgentItems && <div className="mb-2 space-y-1 text-[11px] text-text-3">
                <p>Code fix: Approves agent to open a PR against the planned path (agent never merges).</p>
                <p>Cloud action: Approves agent to execute a single scoped cloud action.</p>
              </div>}
              {agentProposals.isError ? <ErrorNote message={(agentProposals.error as Error).message} /> : <AgentProposals />}
              {agentWorkItems.isError ? <ErrorNote message={(agentWorkItems.error as Error).message} /> : <AgentQueue />}
            </div>
          ) : (
            <div className="mb-4 flex items-center justify-between rounded-lg border border-border-subtle bg-surface-2 px-3 py-2 text-xs text-text-3">
              <span>Agent proposals: 0 · Agent queue: 0</span>
              <button
                type="button"
                onClick={() => setAgentWorkExpanded(true)}
                className="font-medium text-teal hover:underline flex items-center gap-1"
              >
                Hand to agents ▸
              </button>
            </div>
          )}

          {/* Triage toolbar */}
          {!queue.isLoading && !queue.isError && !actionable && lowCount > 3 * highCount && lowCount > 0 && (
            <button type="button" onClick={() => { setActionable(true); setRiskBand("all"); }} className="mb-3 w-full rounded-lg border border-teal/30 bg-teal/5 px-3 py-2 text-left text-xs text-teal">
              Focus on {highCount} high-risk (61+) · hide {lowCount} medium/low{scanWindowIncomplete ? " in this scan window" : ""} →
            </button>
          )}
          <div className="mb-4 space-y-3 rounded-lg border border-border-subtle bg-surface-2 p-3">
            {/* Row 1: Instant search + Sort selector */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="relative flex-1 min-w-[200px] max-w-sm">
                <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-text-3" />
                <input
                  type="text"
                  aria-label="Search queue"
                  placeholder="Filter by title, check ID, target, summary…"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full rounded-md border border-border-subtle bg-surface pl-8 pr-7 py-1.5 text-xs text-text placeholder:text-text-3 focus:border-teal focus:outline-none"
                />
                {searchQuery && (
                  <button
                    type="button"
                    aria-label="Clear search"
                    onClick={() => setSearchQuery("")}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-text-3 hover:text-text"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>

              <div className="flex items-center gap-2">
                <label htmlFor="queue-sort-select" className="text-[11px] text-text-3 font-medium">Sort:</label>
                <select
                  id="queue-sort-select"
                  aria-label="Sort queue"
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as "risk" | "findings" | "unlocks" | "newest")}
                  className="rounded border border-border-subtle bg-surface px-2 py-1 text-xs text-text-2 focus:border-teal focus:outline-none"
                >
                  <option value="risk">Highest risk</option>
                  <option value="findings">Most findings</option>
                  <option value="unlocks">Most unlocks</option>
                  <option value="newest">Newest</option>
                </select>
              </div>
            </div>

            {/* Row 2: Risk-band pills + Action class pills */}
            <div className="flex flex-wrap items-center justify-between gap-y-2 gap-x-4 border-t border-border-subtle/40 pt-2.5">
              {/* Risk-band pills */}
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-[11px] text-text-3 mr-1">Risk{scanWindowIncomplete ? " (in this scan window)" : ""}:</span>
                {(
                  [
                    { id: "all", label: "All", count: riskBandCounts.all },
                    { id: "page", label: "Top / Page (81+)", count: riskBandCounts.page },
                    { id: "high", label: "High (61–80)", count: riskBandCounts.high },
                    { id: "pipeline", label: "Medium (41–60)", count: riskBandCounts.pipeline },
                    { id: "monitor", label: "Low / Monitor", count: riskBandCounts.monitor },
                  ] as const
                ).map((b) => {
                  const active = riskBand === b.id;
                  return (
                    <button
                      key={b.id}
                      type="button"
                      onClick={() => { setRiskBand(b.id); setActionable(false); }}
                      className={`rounded px-2 py-0.5 text-[11px] font-medium transition-colors ${
                        active
                          ? "bg-surface-3 text-text border border-border"
                          : "text-text-3 hover:text-text-2"
                      }`}
                    >
                      {b.label} {queue.isError ? <span className="tabular-nums opacity-70">(unread)</span> : queue.data && <span className="tabular-nums opacity-70">({b.count})</span>}
                    </button>
                  );
                })}
                <button type="button" aria-pressed={actionable} onClick={() => { setActionable(!actionable); setRiskBand("all"); }} className="rounded border border-border-subtle px-2 py-0.5 text-[11px] text-teal hover:bg-surface-3">{actionable ? "Show all" : "Actionable (61+)"}</button>
              </div>

              {/* Action class pills alongside them */}
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-[11px] text-text-3 mr-1">Action:</span>
                <button
                  type="button"
                  onClick={() => changeActionClass("")}
                  className={`rounded px-2 py-0.5 text-[11px] transition-colors ${
                    actionClass === "" ? "bg-surface-3 text-text font-medium border border-border" : "text-text-3 hover:text-text-2"
                  }`}
                >
                  Any action
                </button>
                {ACTION_CLASSES.map((a) => {
                  const active = actionClass === a.value;
                  const t = TONE_CLASSES[a.tone];
                  return (
                    <button
                      key={a.value}
                      type="button"
                      onClick={() => changeActionClass(active ? "" : a.value)}
                      title={a.description}
                      className={`rounded px-2 py-0.5 text-[11px] font-medium transition-colors ${
                        active ? `${t.accent} border` : "text-text-3 hover:text-text-2"
                      }`}
                    >
                      {a.label}
                    </button>
                  );
                })}
                <button
                  type="button"
                  onClick={() => setShowLegend((v) => !v)}
                  className="ml-1 text-[11px] text-text-3 underline decoration-dotted hover:text-teal"
                >
                  {showLegend ? "hide" : "what do these mean?"}
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] text-text-3">
              <span>View:</span>
              <button type="button" aria-pressed={queueViewMode === "cluster"} onClick={() => setQueueViewMode("cluster")} className={queueViewMode === "cluster" ? "text-teal" : "hover:text-text"}>By cluster</button>
              <button type="button" aria-pressed={queueViewMode === "campaign"} onClick={() => setQueueViewMode("campaign")} className={queueViewMode === "campaign" ? "text-teal" : "hover:text-text"}>By campaign</button>
              {actionable && <span>Unscored clusters remain visible.</span>}
            </div>

            {showLegend && (
              <div className="pt-2">
                <ActionClassLegend />
              </div>
            )}
          </div>

          <div className="mb-6">
            {queue.isLoading && <Loading />}
            {queue.isError && <ErrorNote message="Could not load the decision queue — this is not evidence nothing is waiting." />}
            {queue.data?.truncated && (
              <div role="status" className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border-subtle bg-surface px-4 py-2.5 text-xs text-text-2">
                <span>
                  This queue is built from {(queue.data.decisions_read ?? 0).toLocaleString()} of{" "}
                  {(queue.data.decisions_total ?? 0).toLocaleString()} pending decisions, read isolate, destroy, remediate, modify, then observe.
                  Clusters may be missing or short. Scan another window or pick an action class to narrow the scan.
                  Decisions can move between windows as they change, so they may be repeated or missed.
                </span>
                {queue.data?.next_scan_cursor && !queue.isError && (
                  <button
                    type="button"
                    onClick={() => setScanCursors((cursors) => [...cursors, queue.data!.next_scan_cursor!])}
                    disabled={queue.isFetching}
                    className="shrink-0 text-xs font-medium text-teal hover:underline disabled:opacity-40"
                  >
                    Scan next window →
                  </button>
                )}
              </div>
            )}
            {queueItems.length === 0 && !queue.isLoading && !queue.isError && (
              <div className="rounded-lg border border-border-subtle bg-surface p-6 text-center text-xs text-text-3">
                {scanWindowIncomplete
                  ? "No decisions waiting for action in this scanned window; others may still be waiting."
                  : "No decisions waiting for action. Nothing runs without an approval, so anything proposed will appear here."}
              </div>
            )}
            {queueItems.length > 0 && sortedQueue.length === 0 && !queue.isLoading && !queue.isError && (
              <div className="rounded-lg border border-border-subtle bg-surface p-6 text-center text-xs text-text-3 space-y-2">
                <p>No decisions match the current risk band or search query{scanWindowIncomplete ? " in this scan window" : ""}.</p>
                <button
                  type="button"
                  onClick={() => { setRiskBand("all"); setActionable(false); setSearchQuery(""); }}
                  className="text-[11px] text-teal hover:underline"
                >
                  Clear filters
                </button>
              </div>
            )}
            {sortedQueue.length > 0 && (
              <div className="space-y-5">
                {queueViewMode === "campaign" ? <><p className="text-[11px] text-text-3">Risk verdict: Records human verdict in Vulngraph (does not modify cloud resources).</p><CampaignCards items={sortedQueue.flatMap(({ group }) => group)} isAdmin={isAdmin} incomplete={scanWindowIncomplete} /></> : sortedQueue.map(({ group, isGroup }) => (
                  <div key={group.map((q) => q.cluster_key).join("::")}>
                    <p className="mb-1 text-[11px] text-text-3">Records human verdict in Vulngraph (does not modify cloud resources).</p>
                    {isGroup ? <PatternGroupCard group={group} isAdmin={isAdmin} /> : <QueueCard item={group[0]} isAdmin={isAdmin} />}
                  </div>
                ))}
              </div>
            )}
            {(scanCursors.length > 1 || queue.data?.next_scan_cursor) && (
              <div className="mt-4 flex justify-center gap-2">
                {scanCursors.length > 1 && (
                  <Button onClick={() => setScanCursors((cursors) => cursors.slice(0, -1))}>Previous scan window</Button>
                )}
                {queue.data?.next_scan_cursor && !queue.isError && (
                  <Button onClick={() => setScanCursors((cursors) => [...cursors, queue.data!.next_scan_cursor!])} disabled={queue.isFetching}>
                    Next scan window
                  </Button>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Decision Log View — historical summary, hotspots, and audit trail */}
      {!queueView && (
        <>
          {/* Summary banner — whole-trail aggregates, independent of loaded pages. */}
          {(summary?.total ?? 0) > 0 && (
            <div className="glass mb-4 flex flex-wrap items-center gap-x-6 gap-y-1 rounded-lg px-4 py-3 text-[11px]">
              {quickWins > 0 && (
                <button onClick={() => { setOutcome("safe_to_fix"); setView(false); }} className="font-medium text-teal hover:underline">
                  {quickWins} safe to fix — start here →
                </button>
              )}
              {/* The live queue: the same numbers Home's verdicts card shows. */}
              {allQueue.isError && (
                <span className="text-red">Could not load the verdict queue — this is not evidence nothing is waiting.</span>
              )}
              {queued.proposals > 0 && (
                // Opens the queue it counts: unfiltered, as the count is.
                <button onClick={() => { changeActionClass(""); setView(true); }} className="font-medium text-red hover:underline">
                  {/* A cut scan counts a floor, as Home's verdicts card says. */}
                  {allQueue.data?.truncated ? "At least " : ""}
                  {queued.verdicts.toLocaleString()} {queued.verdicts === 1 ? "verdict awaits" : "verdicts await"} you, covering{" "}
                  {allQueue.data?.truncated ? "at least " : ""}
                  {queued.proposals.toLocaleString()} {queued.proposals === 1 ? "proposal" : "proposals"} — review &amp; approve →
                </button>
              )}
              {/* The trail: every decision ever logged, re-decisions and answered
                  ones included. History, not a to-do count. */}
              {counts.escalated > 0 && (
                <button onClick={() => { setOutcome("escalated"); setView(false); }} className="text-text-2 hover:underline">
                  {counts.escalated.toLocaleString()} escalations logged, all time →
                </button>
              )}
              {counts.parked_for_approval > 0 && (
                <button onClick={() => { setOutcome("parked_for_approval"); setView(false); }} className="text-amber hover:underline">
                  {counts.parked_for_approval.toLocaleString()} parked for approval, all time →
                </button>
              )}
              {uniqueResources > 0 && (
                <span className="text-text-3">{uniqueResources} unique assets affected</span>
              )}
              {alreadyRuled > 0 && (
                <span
                  className="text-text-3"
                  title="A human already ruled on these patterns, so the agent stopped re-asking"
                >
                  {alreadyRuled} already answered
                </span>
              )}
              {escalationReasonParts.length > 0 && (
                <span className="text-text-3">
                  <span title={`Reasons are recorded for ${reasonsCovered} of ${counts.escalated} escalations`}>
                    why ({reasonsCovered} of {counts.escalated}):
                  </span>
                  {escalationReasonParts.map((p) => (
                    <span key={p.key}>
                      <span className="mx-1 text-border-subtle">·</span>
                      <span title={p.title}>{p.text}</span>
                    </span>
                  ))}
                </span>
              )}
            </div>
          )}

          {/* Repeated-escalation hotspots — collapsible (collapsed by default) so it never buries actionable items */}
          {hotspots.length > 0 && (
            <div className="mb-4 rounded-lg border border-red/20 bg-red/5 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-[11px] uppercase tracking-wide text-text-3">
                  Repeated escalations — Top {hotspots.length} {hotspots.length === 1 ? "entity has" : "entities have"} 3+ escalations in the last 30 days
                </div>
                <button
                  type="button"
                  onClick={() => setHotspotsExpanded((v) => !v)}
                  className="text-[11px] font-medium text-red hover:underline"
                  aria-expanded={hotspotsExpanded}
                >
                  {hotspotsExpanded ? "Hide repeated escalations ▾" : `Show repeated escalations (${hotspots.length}) ▸`}
                </button>
              </div>
              {hotspotsExpanded && (
                <div className="mt-2 space-y-1.5 border-t border-red/20 pt-2">
                  {hotspots.map(([key, v]) => (
                    <div key={key} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
                      <span className="shrink-0 rounded border border-red/30 bg-red/10 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-red">
                        {v.count}×
                      </span>
                      <span className="min-w-0 max-w-full truncate font-medium text-text-2" title={v.title}>
                        {v.title}
                      </span>
                      <span className="min-w-0 max-w-full truncate font-mono text-[11px] text-text-3" title={key}>{shortenArn(key)}</span>
                      <div className="ml-auto flex shrink-0 items-center gap-2">
                        <Link
                          to="/investigate/assets/$id"
                          params={{ id: key }}
                          className="text-[11px] text-text-3 hover:text-teal"
                        >
                          asset →
                        </Link>
                        <Link
                          to="/investigate/findings"
                          search={findingsListSearch({ ids: v.findingId })}
                          className="text-[11px] text-teal hover:underline"
                        >
                          findings →
                        </Link>
                      </div>
                    </div>
                  ))}
                  <p className="mt-2 text-[11px] text-text-3">
                    These entities keep triggering escalations — they likely need a direct fix rather than repeated approvals.
                  </p>
                </div>
              )}
            </div>
          )}

          {/* Filters on Decision Log */}
          <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-2">
            <div className="flex items-center gap-2">
              <label htmlFor="decisions-outcome-filter" className="text-[11px] text-text-3">
                Show:
              </label>
              <select
                id="decisions-outcome-filter"
                value={outcome}
                onChange={(e) => {
                  if (e.target.value === "needs_action") {
                    setOutcome("");
                    setView(true);
                  } else {
                    setOutcome(e.target.value);
                    setView(false);
                  }
                }}
                className="rounded border border-border-subtle bg-surface-2 px-2 py-1 text-[12px] text-text-2"
              >
                <option value="">All</option>
                <option value="needs_action">Needs action{needsAction !== undefined ? ` (${needsAction})` : ""}</option>
                <option value="safe_to_fix">Safe to fix{quickWins > 0 ? ` (${quickWins})` : ""}</option>
                <option value="observed">Observed (read-only)</option>
                <option value="escalated">Escalated</option>
                <option value="parked_for_approval">Parked for approval</option>
              </select>
            </div>

            {/* Action-class pills for log */}
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => changeActionClass("")}
                className={`rounded px-2 py-1 text-[11px] transition-colors ${
                  actionClass === "" ? "bg-surface-3 text-text" : "text-text-3 hover:text-text-2"
                }`}
              >
                Any action
              </button>
              {summary && summary.total > 0 && (
                <span className="text-[11px] text-text-3" title="Every logged decision, split by the action it proposed, whatever its outcome">
                  all {summary.total.toLocaleString()} decisions by proposed action:
                </span>
              )}
              {ACTION_CLASSES.map((a) => {
                const n = actionClassCounts[a.value] ?? 0;
                if (n === 0) return null;
                const active = actionClass === a.value;
                const t = TONE_CLASSES[a.tone];
                return (
                  <button
                    key={a.value}
                    type="button"
                    onClick={() => changeActionClass(active ? "" : a.value)}
                    title={a.description}
                    className={`rounded px-2 py-1 text-[11px] font-medium transition-colors ${
                      active ? t.accent : "text-text-3 hover:text-text-2"
                    }`}
                  >
                    {a.label} <span className="tabular-nums opacity-70">{n}</span>
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={() => setShowLegend((v) => !v)}
              className="text-[11px] text-text-3 underline decoration-dotted hover:text-teal"
            >
              {showLegend ? "hide" : "what do these mean?"}
            </button>
          </div>

          {showLegend && (
            <div className="mb-4">
              <ActionClassLegend />
            </div>
          )}

          {isLoading && <Loading />}
          {isError && <ErrorNote message={(error as Error).message} />}
          {!isLoading && !isError && items.length === 0 && (outcome || actionClass) && (
            <div className="rounded-lg border border-border-subtle bg-surface p-8 text-center space-y-2">
              <p className="text-xs text-text-3">No decisions match this filter.</p>
              {summary && summary.total > 0 && (
                <p className="text-[11px] text-text-3">
                  {summary.total.toLocaleString()} decisions are on the trail; none of them is {filterLabel(outcome, actionClass)}.
                </p>
              )}
              {outcome === "parked_for_approval" && (
                <p className="text-[11px] text-text-3">
                  This counts decisions recorded as parked; escalated verdicts waiting for a person are under{" "}
                  <button onClick={() => setView(true)} className="text-teal hover:underline">
                    Needs action
                  </button>
                  .
                </p>
              )}
              <button onClick={() => { setOutcome(""); changeActionClass(""); }} className="inline-block mt-2 text-[11px] text-teal hover:underline">
                Show all decisions
              </button>
            </div>
          )}
          {!isLoading && !isError && items.length === 0 && !outcome && !actionClass && (
            <div className="rounded-lg border border-border-subtle bg-surface p-8 text-center space-y-2">
              <p className="text-xs text-text-3">No agent decisions yet.</p>
              <p className="text-[11px] text-text-3">
                Decisions appear here once the reasoning agent evaluates a finding above the pipeline threshold.
              </p>
              <Link to="/investigate/findings" className="inline-block mt-2 text-[11px] text-teal hover:underline">
                Review findings →
              </Link>
            </div>
          )}
          {items.length > 0 && (
            <>
              <div className="space-y-2">
                {items.map((d) => (
                  <DecisionCard key={d.id} decision={d} onSelect={setSelectedDecision} />
                ))}
              </div>
              {hasNextPage && (
                <div className="mt-4 flex justify-center">
                  <Button onClick={() => fetchNextPage()} disabled={isFetchingNextPage}>
                    {isFetchingNextPage ? "Loading…" : "Load more"}
                  </Button>
                </div>
              )}
            </>
          )}
        </>
      )}

      <DecisionDetailPanel
        decision={selectedDecision}
        onClose={() => setSelectedDecision(null)}
      />
    </div>
  );
}

// Only mounted for admins: the proposal endpoint is session-admin-only.
function KnowledgeProposals() {
  const q = useClaimProposals("agent");
  const files = useClaimProposals("file");
  return (
    <section aria-label="Knowledge proposals" className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border-subtle bg-surface px-3 py-2 text-xs">
      <div>
        <span className="font-medium text-text">Knowledge proposals</span>
        {(q.isLoading || files.isLoading) && <span className="ml-2 text-text-3">Loading…</span>}
        {(q.isError || files.isError) && <span role="alert" className="ml-2 text-red">Could not load all proposals.</span>}
        {q.data && files.data && <span className="ml-2 text-text-3">{q.data.length === 100 || files.data.length === 100 ? "At least " : ""}{q.data.length + files.data.length} awaiting review</span>}
      </div>
      <Link to="/settings" search={{ sub: "knowledge", tab: "proposals" } as Record<string, string>} className="text-teal hover:underline">Review →</Link>
    </section>
  );
}


function DecisionCard({ decision: d, onSelect }: { decision: Decision; onSelect: (d: Decision) => void }) {
  const detail = parse(d.details);
  const tone = actionTone(detail.action_class);
  const toneClasses = TONE_CLASSES[tone];

  const isCriticalEscalated = tone === 'red' && detail.outcome === 'escalated';

  return (
    <div
      role="button"
      tabIndex={0}
      className={`rounded-xl border bg-surface-2 overflow-hidden activity-shimmer-hover transition-colors cursor-pointer hover:bg-surface-3/50 ${toneClasses.border}${isCriticalEscalated ? ' activity-conic-border' : ''}`}
      style={{borderLeft: `3px solid ${tone === 'teal' ? 'var(--graph-teal)' : tone === 'amber' ? 'var(--graph-amber)' : tone === 'red' ? 'var(--graph-red)' : 'var(--graph-border)'}`}}
      onClick={() => onSelect(d)}
      onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && onSelect(d)}
    >
      {/* Card header — action class accent strip + meta */}
      <div className="flex items-start gap-3 p-3">
        {/* Accent icon */}
        <div className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border ${toneClasses.accent}`}>
          <ActionIcon action_class={detail.action_class} />
        </div>

        {/* Main content */}
        <div className="min-w-0 flex-1">
          {/* Row 1: action label + badges */}
          <div className="flex flex-wrap items-center gap-2">
            <span className={`text-[12px] font-semibold ${toneClasses.text}`}>
              {labelAction(detail.action_class, d.action)}
            </span>

            {/* Confidence band badge, labelled with what it rests on: a cold
                start is the ledger's starting state, not an alarm. */}
            {detail.confidence_band && (
              <span
                className="rounded border border-border-subtle bg-surface-3 px-1.5 py-0.5 text-[11px] font-medium uppercase tracking-wide text-text-3"
                title={CONFIDENCE_REASON_META[d.confidence_reason]?.title ?? CONFIDENCE_BAND_TITLE[detail.confidence_band]}
              >
                {confidenceText(detail.confidence_band, d.confidence_reason)}
              </span>
            )}

            {/* Blast radius badge */}
            {(detail.blast_radius ?? 0) > 0 && (
              <span className="rounded border border-amber/30 bg-amber/10 px-1.5 py-0.5 text-[11px] font-medium text-amber">
                ↔ {detail.blast_radius_lower_bound ? "at least " : ""}{detail.blast_radius} {detail.blast_radius === 1 ? "asset" : "assets"} at risk
              </span>
            )}
            {(detail.blast_radius ?? 0) === 0 && detail.blast_radius_known !== false && detail.blast_radius_lower_bound && (
              <span
                className="rounded border border-amber/30 bg-amber/10 px-1.5 py-0.5 text-[11px] font-medium text-amber"
                title="A lower bound: the walk holds an AWS IAM role or user, whose data-plane access and sts:AssumeRole grants on roles outside the inventory are not modelled."
              >
                blast radius {BLAST_ZERO_FLOOR}
              </span>
            )}
            {(detail.blast_radius ?? 0) === 0 && detail.blast_radius_known === false && (
              <span
                className="rounded border border-amber/30 bg-amber/10 px-1.5 py-0.5 text-[11px] font-medium text-amber"
                title="The blast-radius walk failed at decision time — this is not evidence the action's reach is small."
              >
                blast radius unmeasured
              </span>
            )}

            {/* Safety band — how risky the fix is to apply */}
            <SafetyBadge band={detail.safety_band} actionClass={detail.action_class} />

            {/* Outcome badge */}
            <OutcomeBadge outcome={detail.outcome} />
          </div>

          {/* Row 2: plan summary — this IS the plan. Show it prominently, always visible. */}
          {detail.summary && (
            <p className="mt-1.5 text-[12px] leading-relaxed text-text">
              {detail.summary}
            </p>
          )}

          {/* Where to apply the fix */}
          <FixLocationLine fix={detail.fix_location} className="mt-1.5" />

          {/* Row 3: target + resource */}
          <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-text-3">
            {/* Actor */}
            <span className="flex items-center gap-1">
              {d.actor === "agent" ? (
                <>
                  <Bot className="h-3 w-3 text-teal" />
                  <span className="text-teal">agent</span>
                </>
              ) : (
                d.actor?.split("@")[0] ?? "—"
              )}
            </span>

            <span className="text-border-subtle">·</span>

            {/* Timestamp */}
            <span title={new Date(d.ts).toLocaleString()}>{timeAgo(d.ts)}</span>

            {/* Target finding link */}
            {d.target_type === "finding" && d.target_id && (
              <>
                <span className="text-border-subtle">·</span>
                <Link
                  to="/investigate/findings/$id"
                  params={{ id: d.target_id }}
                  className="text-teal hover:underline"
                  onClick={(e) => e.stopPropagation()}
                >
                  {d.target_title || d.target_id}
                </Link>
              </>
            )}

            {/* Target asset link */}
            {d.target_type === "asset" && d.target_id && (
              <>
                <span className="text-border-subtle">·</span>
                <Link
                  to="/investigate/assets/$id"
                  params={{ id: d.target_id }}
                  className="text-teal hover:underline"
                  onClick={(e) => e.stopPropagation()}
                >
                  {d.target_title || d.target_id}
                </Link>
              </>
            )}

            {/* Resource ARN */}
            {d.target_resource && (
              <>
                <span className="text-border-subtle">·</span>
                <span className="font-mono text-[11px]" title={d.target_resource}>
                  {shortenArn(d.target_resource)}
                </span>
                {d.target_type !== "asset" && (
                  <Link
                    to="/investigate/assets/$id"
                    params={{ id: d.target_resource }}
                    className="text-[11px] text-teal hover:underline"
                    onClick={(e) => e.stopPropagation()}
                  >
                    asset →
                  </Link>
                )}
              </>
            )}
          </div>
        </div>

        {/* Right side: CTA */}
        <div className="flex shrink-0 items-center gap-2" onClick={(e) => e.stopPropagation()}>
          <button
            onClick={(e) => { e.stopPropagation(); onSelect(d); }}
            className="inline-flex items-center gap-1 rounded border border-teal/30 bg-teal/5 px-2 py-1 text-[11px] font-medium text-teal hover:bg-teal/10 transition-colors"
          >
            Review →
          </button>
        </div>
      </div>
    </div>
  );
}

function shortenArn(s: string): string {
  return shortenId(s, { keepArnType: true, maxLen: 60 });
}

// filterLabel names the active Show / action-class filter in the empty state.
const OUTCOME_FILTER_LABEL: Record<string, string> = {
  needs_action: "waiting on action",
  safe_to_fix: "safe to fix",
  observed: "observed (read-only)",
  escalated: "escalated",
  parked_for_approval: "parked for approval",
};

function filterLabel(outcome: string, actionClass: string): string {
  const parts = [];
  if (outcome) parts.push(OUTCOME_FILTER_LABEL[outcome] ?? outcome.replace(/_/g, " "));
  if (actionClass) parts.push(`a ${actionClass} proposal`);
  return parts.join(" and ");
}

function OutcomeBadge({ outcome }: { outcome?: string }) {
  if (!outcome) return null;
  const meta = OUTCOME_META[outcome];
  const tone = meta?.tone ?? "border-border-subtle bg-surface text-text-2";
  return (
    <span
      className={`rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase ${tone}`}
      title={meta?.title}
    >
      {meta?.label ?? outcome.replace(/_/g, " ")}
    </span>
  );
}
