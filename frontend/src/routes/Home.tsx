import { WorkerCapacityNotice } from "../components/WorkerCapacityNotice";
import { useState, type ElementType } from "react";
import { Link } from "@tanstack/react-router";
import {
  ShieldAlert, CheckCircle2, ShieldCheck, Plus, GitCompareArrows, Siren,
  MessageSquare, ChevronDown,
} from "lucide-react";
import {
  useAssetSummary,
  useCompliance,
  useConnectors,
  useDecisionsSummary,
  useDriftEvents,
  useDriftView,
  useFindingClusters,
  useFindingSummary,
  useGraphStats,
  useGraphStatus,
  useQueueSummary,
  usePrefetchFinding,
  useRecentDecisions,
  type DriftEvent,
} from "../lib/queries";
import { ErrorNote, Skeleton, ScoreBadge } from "../components/ui";
import { ConnectSourceNotice } from "../components/ConnectSourceNotice";
import { OUTCOME_META } from "../lib/actions";
import { timeAgo as timeAgoBase, scoreToBand, SCORE_THRESHOLDS } from "../lib/format";
import { openAssistant } from "../lib/assistant";
import { graphStateLabel, graphUnbuiltNotice } from "../lib/graphStatus";
import { countConnectorHealth } from "../lib/connectorHealth";
import { mergeDriftReads } from "../lib/driftCounts";
import { clusterFixText, findingsListSearch } from "../lib/findingLinks";

const timeAgo = (iso?: string) => timeAgoBase(iso, "compact");

// A freshness stamp says which of three things it is: still loading, unknown
// (the read failed), or the time — "never" only once the read answered empty.
// A bare "—" before data arrives would read the same as an empty trail.
function freshness(q: { isPending: boolean; isError: boolean }, iso?: string | null): string {
  if (q.isError) return "unknown";
  if (q.isPending) return "loading…";
  return iso ? timeAgo(iso) : "never";
}

const RECENT_DECISIONS = 5;
// Signals shows the five worst clusters outside the monitor band. The server
// sorts by score, worst first, and monitor is the lowest scored band, so the
// top twenty always hold the scored ones; only still-unscored clusters
// (score 0, sorted last) can fall past twenty monitor clusters.
const HOME_CLUSTER_LIMIT = 20;

// Every number on this page goes through fmt — an unseparated "12345" reads as
// noise, "12,345" reads as a quantity.
const fmt = (n: number) => n.toLocaleString("en-US");

// Home has exactly three levels, top to bottom, and nothing else:
//   1. What should I do right now?  → two action cards, one number each
//   2. Is the system healthy?       → four tiles, one number + one sentence each
//   3. What's new?                  → signals, changes, decisions
// The four-stage pipeline strip is a single quiet footer line: its numbers all
// live somewhere above, so as a grid of cells it was pure duplication.
export function Home() {
  // Home reads only what it shows: the queue's counts, not the queue; the five
  // newest decisions, not a page of the trail; the worst clusters, not all.
  const summary = useFindingSummary();
  const clusters = useFindingClusters({ limit: HOME_CLUSTER_LIMIT });
  const compliance = useCompliance();
  const connectors = useConnectors();
  const decisions = useRecentDecisions(RECENT_DECISIONS);
  const queue = useQueueSummary();
  const graphStatus = useGraphStatus();
  const graphStats = useGraphStats();
  const assetSummary = useAssetSummary();
  const drift = useDriftEvents("24h");
  // "Newly exposed" is its own kind read, never a count over the capped feed,
  // which a burst of first sightings can fill without one exposure in it.
  const exposures = useDriftEvents("24h", "new_exposure");
  // Changes are read on their own only when the feed was capped (Recent changes).
  const changes = useDriftEvents("24h", "changed", Boolean(drift.data?.truncated) || (drift.data?.events.length ?? 0) >= 200);
  // The "newly exposed" count is what Drift's Exposure only filter lists as
  // new (GET /api/drift/view exposed=true, as MCP summarize_drift exposed
  // true): exposure changes, and first sightings with a public address.
  const exposedView = useDriftView({ since: "24h", exposed: true, view: "flat", limit: 1 });

  const bands = summary.data?.by_band ?? {};
  // The page band IS the "fix now" number. The high band is fix-soon, so
  // adding it would inflate the headline.
  const page = bands.page ?? 0;
  const pipeline = bands.pipeline ?? 0;
  const monitor = bands.monitor ?? 0;
  // Findings with no band yet (score=0, awaiting enrichment after sync), counted by the server.
  const unenriched = summary.data?.unenriched ?? 0;
  // The Urgent tab's count: the must_fix class, the number the tab label shows.
  // No class breakdown is unknown, not zero.
  const urgentCount = summary.data?.by_must_fix_class ? summary.data.by_must_fix_class.must_fix ?? 0 : undefined;

  // A failed /api/connectors request must never collapse to the same 0/0 an
  // account with zero configured connectors would show — that reads as
  // "perfectly healthy" during an outage. connError is checked everywhere
  // okConn/totalConn/pendingConn feed a verdict below.
  const connError = connectors.isError;
  // "Synced" means a sync succeeded recently and completely. The definition is
  // the server's connector health, shared with the connectors page's chips.
  const connList = connectors.data ?? [];
  const health = countConnectorHealth(connList);
  const okConn = health.ok;
  // A disabled connector is neither synced nor failing: it is left out of the
  // ratio, as the estate overview counts enabled connectors only.
  const totalConn = connList.length - health.disabled;
  const pendingConn = totalConn - okConn;
  // Red is for what needs a person: a failed, stale or partial sync. Pending
  // and in-progress syncs are amber: the next sync carries them on.
  const connFailing = health.error + health.stale + health.partial;
  const connIssues = [
    health.pending > 0 && `${fmt(health.pending)} pending sync`,
    health.error > 0 && `${fmt(health.error)} failed`,
    health.stale > 0 && `${fmt(health.stale)} stale`,
    health.partial > 0 && `${fmt(health.partial)} partial`,
    health.in_progress > 0 && `${fmt(health.in_progress)} in progress`,
    health.interrupted > 0 && `${fmt(health.interrupted)} interrupted, retrying`,
  ].filter(Boolean).join(" · ");
  // Nothing connected yet: every zero on this page is "no data", not "all clear".
  const firstRun = connectors.isSuccess && connList.length === 0;

  const lastDecision = decisions.data?.items?.[0]?.ts;
  const lastSync = connectors.data
    ?.map((c) => c.last_synced_at).filter((x): x is string => !!x).sort().at(-1);

  const decItems = decisions.data?.items ?? [];
  // Whole-trail outcome tallies for the footer's Learn segment — server-side
  // aggregates, not a fold over the first page of the paginated list (that
  // badly undercounted once the trail outgrew one page).
  const decisionsSummary = useDecisionsSummary();
  // These count the decision trail (every decision ever logged), not the open
  // queue the verdicts card counts, so they are labelled as history.
  const parkedTotal = decisionsSummary.data?.parked_for_approval ?? 0;
  const escalatedTotal = decisionsSummary.data?.escalated ?? 0;
  const learnFact = decisionsSummary.isError
    ? "unavailable"
    : decisionsSummary.data
      ? `${fmt(escalatedTotal)} escalated · ${fmt(parkedTotal)} parked, all time`
      : "loading…";

  const topClusters = (clusters.data?.items ?? [])
    .filter((c) => c.worst_band !== "monitor")
    .slice(0, 5);

  // Failing and not assessed are different statements: total - passing folded
  // controls nobody could evaluate into "failing".
  const postureParts = compliance.data
    ? [
        compliance.data.failing > 0 && `${fmt(compliance.data.failing)} failing`,
        compliance.data.partial > 0 && `${fmt(compliance.data.partial)} partially assessed`,
        compliance.data.not_assessed > 0 && `${fmt(compliance.data.not_assessed)} not assessed`,
      ].filter(Boolean).join(" · ")
    : "";

  // Latest decision, for the footer strip.
  const latestDec = decItems[0];

  // Recent decisions for the decisions section.
  const recentDecisions = decItems.slice(0, RECENT_DECISIONS);

  // Distinct verdicts the queue actually needs (pattern groups count as one) —
  // "80 proposals" sounds like an afternoon; "5 verdicts" is the truth. The
  // server counts them as queueVerdicts does.
  const patternCount = queue.data?.verdicts ?? 0;
  const proposalCount = queue.data?.proposals ?? 0;
  // A cut scan counted only the decisions it read: its counts are floors, so
  // zero there is "none among those read", never "no verdicts waiting".
  const queuePartial = Boolean(
    queue.data?.truncated || queue.data?.proposals_lower_bound || queue.data?.verdicts_lower_bound,
  );
  // A floor of zero is no number at all: the card says verdicts may wait and
  // how much was read, never "at least 0".
  const queueUnknown = queuePartial && patternCount === 0;
  const queueRead = queuePartial
    ? `only ${fmt(queue.data?.decisions_read ?? 0)} of ${fmt(queue.data?.decisions_total ?? 0)} pending decisions were read`
    : "";

  const assetTotal = assetSummary.data?.total;

  // Drift — newest-first inventory/exposure changes in the last 24h; exposure
  // changes rank above benign new-asset noise so the worst change leads.
  const driftRank: Record<DriftEvent["kind"], number> = {
    new_exposure: 0, changed: 1, new_asset: 2, removed_exposure: 3,
  };
  const allDrift = drift.data?.events ?? [];
  // /api/drift/events returns no total: a page the server cut (truncated, which
  // it can set below the 200 limit) is a floor, not a count, so it's disclosed
  // with a "+" rather than presented as an exact population.
  const driftTotal = allDrift.length;
  const driftAtCap = Boolean(drift.data?.truncated) || driftTotal >= 200;
  // A capped feed can be all first sightings, so the worst-first list also
  // ranks the kinds' own reads: a change the cap left out still leads.
  const ranked = driftAtCap ? mergeDriftReads(drift.data, exposures.data, changes.data) : allDrift;
  // A name read for the first time is no more a change than a first sighting.
  const rankOf = (e: DriftEvent) => (e.first_recorded ? driftRank.new_asset : driftRank[e.kind]);
  const driftEvents = [...ranked]
    .sort((a, b) =>
      rankOf(a) - rankOf(b) ||
      (b.detected_at > a.detected_at ? 1 : -1)
    )
    .slice(0, 6);
  const exposedKind = (k: string) => exposedView.data?.by_kind.find((b) => b.value === k)?.count ?? 0;
  const newlyExposed = exposedKind("new_exposure");
  const firstSeenExposed = exposedKind("new_asset");
  const newExposures = newlyExposed + firstSeenExposed;
  const exposedFloor = exposedView.data && !exposedView.data.complete ? "+" : "";
  const exposuresLabel = !exposedView.data
    ? exposedView.isError ? "newly exposed: unknown" : undefined
    : newExposures > 0
      ? [
          newlyExposed > 0 && `${fmt(newlyExposed)}${exposedFloor} newly exposed`,
          firstSeenExposed > 0 && `${fmt(firstSeenExposed)}${exposedFloor} first seen with a public IP`,
        ].filter(Boolean).join(" · ")
      : exposedView.data.complete ? "nothing newly exposed" : "newly exposed: unknown (window incomplete)";

  // Graph size — feeds the footer's Correlate segment. Counts from a graph
  // that is not ready (never built, rebuilding) are not its size.
  const graphNodes = (() => {
    const stats = graphStats.data;
    if (!stats?.ready) return null;
    const total = stats.nodes.assets + stats.nodes.roles + stats.nodes.repos;
    return total >= 1000 ? `${Math.round(total / 100) / 10}k` : String(total);
  })();

  return (
    <div className="space-y-7">
      <WorkerCapacityNotice status={graphStatus.data} />
      {/* Header — identity and freshness only; the action cards below are the verdict */}
      <div className="flex items-baseline justify-between gap-4">
        <h1 className="font-display text-2xl font-semibold tracking-tight text-text">Security posture</h1>
        <p className="shrink-0 text-right text-[12px] text-text-3 tabular-nums">
          synced {freshness(connectors, lastSync)} · last decision {freshness(decisions, lastDecision)}
        </p>
      </div>

      {firstRun && <ConnectSourceNotice variant="panel" />}

      {/* Runtime sensor alerts (ADR 103) are not findings to fix: never in the counts below. */}
      {(summary.data?.runtime_alerts ?? 0) > 0 && (
        <div className="rounded-lg border border-red/30 bg-red/10 px-4 py-3 text-[13px] text-red">
          {fmt(summary.data?.runtime_alerts ?? 0)} open runtime alert{summary.data?.runtime_alerts === 1 ? "" : "s"} from your sensors, not counted as findings.{" "}
          <Link to="/investigate/findings" search={findingsListSearch({ source: "runtime_sensor", grouped: false })} className="underline hover:text-text">Review them →</Link>
        </div>
      )}

      {/* ── 1. What should I do right now? The Urgent set, the top score band
          (a different measure, labelled as one) and the verdict queue. ── */}
      <div className="grid gap-3 sm:grid-cols-3">
        <ActionCard
          value={urgentCount === undefined ? (summary.isError ? "—" : "…") : fmt(urgentCount)}
          headline={urgentCount === 1 ? "urgent finding" : "urgent findings"}
          state={summary.isError ? "error" : summary.isSuccess ? "ready" : "loading"}
          errorLabel="Could not load findings"
          zero={urgentCount === 0}
          caution={unenriched > 0}
          zeroHeadline="No urgent finding"
          sub="Urgent: proven exploitable or actively attacked."
          zeroSub={
            unenriched > 0
              ? `${fmt(unenriched)} finding${unenriched === 1 ? " is" : "s are"} not scored yet, so this is not an all-clear.`
              : "Nothing is classed urgent. That is not evidence nothing is reachable or exploitable."
          }
          cta="Open Urgent"
          href="/investigate/findings"
          search={{ view: "urgent" }}
          icon={Siren}
        />
        <ActionCard
          value={summary.data ? fmt(page) : "…"}
          headline={page === 1 ? "top-band finding" : "top-band findings"}
          state={summary.isError ? "error" : summary.isSuccess ? "ready" : "loading"}
          errorLabel="Could not load findings"
          zero={summary.isSuccess && page === 0}
          caution={unenriched > 0}
          zeroHeadline={
            unenriched > 0
              ? `${fmt(unenriched)} finding${unenriched === 1 ? "" : "s"} not scored yet`
              : "Nothing needs a fix right now"
          }
          sub={`Top band (${SCORE_THRESHOLDS.page}+), as Findings names it: highest risk scores, not yet proven.`}
          zeroSub={
            unenriched > 0
              ? "Scoring runs after sync — this is not an all-clear until it finishes."
              : `No open finding scores ${SCORE_THRESHOLDS.page} or above.`
          }
          cta="Open the band"
          href="/investigate/findings"
          search={{ view: "all", band: "page", grouped: false }}
          icon={ShieldAlert}
        />
        <ActionCard
          value={queueUnknown ? "" : queuePartial ? `at least ${fmt(patternCount)}` : fmt(patternCount)}
          headline={
            queueUnknown
              ? "Verdicts may await you"
              : patternCount === 1
                ? "verdict awaits you"
                : "verdicts await you"
          }
          state={queue.isError ? "error" : queue.isSuccess ? "ready" : "loading"}
          errorLabel="Could not load the verdict queue"
          zero={queue.isSuccess && !queuePartial && proposalCount === 0}
          zeroHeadline="No verdicts waiting"
          sub={
            queueUnknown
              ? `None of the decisions read still needs a verdict, but ${queueRead}: open the queue to read the rest.`
              : queuePartial
                ? `Covering at least ${fmt(proposalCount)} agent proposals: ${queueRead}.`
                : `Covering ${fmt(proposalCount)} agent proposal${proposalCount === 1 ? "" : "s"} — denials and the fixes you run teach it what to propose.`
          }
          zeroSub="The agent has nothing parked for you."
          cta="Give verdicts"
          href="/decisions"
          icon={CheckCircle2}
        />
      </div>

      {/* ── 2. Is the system healthy? One number, one sentence, per tile. ── */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <MetricCard
          value={compliance.data ? `${fmt(compliance.data.passing)} of ${fmt(compliance.data.total - compliance.data.out_of_scope)}` : "—"}
          label="in-scope benchmark controls passing"
          sub={
            firstRun ? "connect a source to evaluate controls"
              : compliance.data ? (postureParts || "all controls passing") : undefined
          }
          accent={compliance.data && postureParts === "" ? "emerald" : "amber"}
          error={compliance.isError}
          loading={compliance.isPending}
          errorLabel="Could not load compliance status"
          href="/compliance"
        />
        {/* Until the connector list arrives there is no ratio: a 0/0 while
            loading reads as "nothing connected". */}
        <MetricCard
          value={connectors.data ? `${fmt(okConn)}/${fmt(totalConn)}` : "—"}
          label="connectors synced"
          sub={!connectors.data ? undefined : pendingConn > 0 ? connIssues : `synced ${timeAgo(lastSync ?? undefined)}`}
          accent={!connectors.data ? "text" : connFailing > 0 ? "red" : pendingConn > 0 ? "amber" : "emerald"}
          error={connError}
          loading={connectors.isPending}
          errorLabel="Could not verify connector status"
          href="/settings"
        />
        <MetricCard
          value={summary.data ? fmt(monitor) : "—"}
          label="lower-risk findings (monitor)"
          sub={
            !summary.data
              ? undefined
              : unenriched > 500
                ? `${fmt(unenriched)} still enriching`
                : `${fmt(pipeline)} more in the pipeline`
          }
          accent="text"
          error={summary.isError}
          loading={summary.isPending}
          errorLabel="Could not load findings"
          href="/investigate/findings"
          search={findingsListSearch({ band: "monitor" })}
        />
        <MetricCard
          value={drift.data ? `${fmt(driftTotal)}${driftAtCap ? "+" : ""}` : "—"}
          label="inventory changes in 24 hours"
          sub={!drift.data ? undefined : exposuresLabel}
          accent={newExposures > 0 ? "red" : "text"}
          error={drift.isError}
          loading={drift.isPending}
          errorLabel="Could not load drift events"
          href="/investigate/drift"
        />
      </div>

      {/* ── 3. What's new? ── */}

      {/* Signals */}
      {clusters.isLoading && <div aria-busy="true" aria-label="Loading signals" className="space-y-2"><span className="sr-only">Loading…</span><Skeleton className="h-5 w-32" />{Array.from({ length: 3 }, (_, i) => <Skeleton key={i} className="h-16 w-full" />)}</div>}
      {clusters.isError && <ErrorNote message="Could not load findings." />}
      {topClusters.length > 0 && (
        <section>
          <SectionHeader
            title="Signals"
            note="Highest-scored open findings"
            linkLabel="View all findings"
            href="/investigate/findings"
            search={findingsListSearch({})}
          />
          <div className="glass overflow-hidden rounded-xl">
            {topClusters.map((c) => (
              <ClusterRow key={c.check_id} cluster={c} />
            ))}
          </div>
        </section>
      )}

      {topClusters.length === 0 && !clusters.isLoading && !clusters.isError && !firstRun && (
        connError ? (
          // Connector status is unknown, not confirmed healthy — never let this
          // fall through to the emerald "everything's fine" copy below.
          <div className="rounded-lg border border-red/30 bg-red/10 px-4 py-3 text-[13px] text-red">
            No findings shown — connector status could not be loaded, so this may reflect an outage rather than a clean bill of health.{" "}
            <Link to="/settings" className="underline hover:text-text">Check connectors →</Link>
          </div>
        ) : pendingConn > 0 ? (
          <div className="rounded-lg border border-amber/30 bg-amber/5 px-4 py-3 text-[13px] text-amber">
            No findings shown — connectors not fully synced ({connIssues}).{" "}
            <Link to="/settings" className="underline hover:text-text">Check connectors →</Link>
          </div>
        ) : (
          <div className="rounded-lg border border-emerald/30 bg-emerald/10 px-4 py-3 text-[13px] text-emerald">
            No actionable findings right now.{" "}
            <Link to="/investigate/findings" search={findingsListSearch({})} className="underline hover:text-text">Review all findings →</Link>
          </div>
        )
      )}

      {/* Recent changes — drift in the last 24h */}
      {driftEvents.length > 0 && (
        <section>
          <SectionHeader
            title="Recent changes"
            note={`${fmt(driftTotal)}${driftAtCap ? "+" : ""} inventory and exposure change${driftTotal !== 1 ? "s" : ""} in the last 24 hours${driftAtCap ? " (capped: open Drift for every change)" : ""}`}
            linkLabel="View all changes"
            href="/investigate/drift"
          />
          <div className="glass overflow-hidden rounded-xl">
            {driftEvents.map((e) => (
              <DriftRow key={`${e.kind}:${e.asset_id}:${e.detected_at}`} event={e} />
            ))}
          </div>
        </section>
      )}

      {/* Recent decisions */}
      {recentDecisions.length > 0 && (
        <section>
          <SectionHeader
            title="Recent decisions"
            note="What the agent and your team decided"
            linkLabel="View all decisions"
            href="/decisions"
          />
          <div className="glass overflow-hidden rounded-xl">
            {recentDecisions.map((d) => (
              <DecisionRow key={d.id} decision={d} />
            ))}
          </div>
        </section>
      )}

      {/* The four loops as one quiet line — the links still go somewhere
          useful, but the numbers do not compete with the tiles. */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-border-subtle pt-3 text-[12px] text-text-3">
        <LoopLink
          name="Sense"
          fact={`synced ${freshness(connectors, lastSync)}`}
          href="/investigate/drift"
        />
        <LoopLink
          name="Correlate"
          fact={
            graphUnbuiltNotice(graphStatus.data, assetTotal)
              ? "graph not built from your inventory yet (correlation pending)"
              : graphNodes
              ? `${graphNodes} nodes${assetTotal != null ? ` · ${fmt(assetTotal)} assets` : ""}`
              : graphStateLabel(graphStatus.data)
          }
          href="/investigate/graph"
        />
        <LoopLink
          name="Decide"
          fact={
            decisions.isError
              ? "unavailable"
              : decisions.isPending
              ? "loading…"
              : latestDec
              ? `${latestDec.actor} ${latestDec.action} · ${timeAgo(latestDec.ts)}`
              : "nothing decided yet"
          }
          href="/decisions"
        />
        <LoopLink
          name="Learn"
          fact={learnFact}
          href="/decisions"
        />
      </div>
    </div>
  );
}

// SectionHeader — one title, one plain-language note, one "view all" link. The
// previous version repeated the count in monospace uppercase micro-type.
function SectionHeader({
  title, note, linkLabel, href, search,
}: { title: string; note: string; linkLabel: string; href: string; search?: Record<string, string> }) {
  return (
    <div className="mb-2.5 flex flex-wrap items-baseline gap-x-2 gap-y-0.5 border-b border-border-subtle pb-2">
      <h2 className="text-[15px] font-semibold text-text">{title}</h2>
      <span className="text-[12px] text-text-3">{note}</span>
      <Link to={href} search={search} className="ml-auto shrink-0 text-[13px] text-teal hover:underline">
        {linkLabel} →
      </Link>
    </div>
  );
}

function ClusterRow({ cluster: c }: { cluster: import("../lib/api").FindingCluster }) {
  const [expanded, setExpanded] = useState(false);
  // Signals is a handful of rows, each a primary link: warm the one pointed at.
  const prefetch = usePrefetchFinding();

  const enriching = !c.max_score_known;

  // Build the inline factors line: KEV, blast radius, resources count.
  type Factor = { kind: "kev" } | { kind: "count"; count: number; label: string };
  const factors: Factor[] = [];
  if (c.known_exploited) factors.push({ kind: "kev" });
  if (c.resources > 1) factors.push({ kind: "count", count: c.resources, label: "resources" });
  if (c.instances > 1) factors.push({ kind: "count", count: c.instances, label: "instances" });

  // Truncated remediation for inline preview (first sentence, max 120 chars).
  const fix = clusterFixText(c);
  const remediationPreview = fix
    ? (() => {
        const first = fix.split(/\.\s/)[0];
        return first.length > 120 ? first.slice(0, 118) + "…" : first;
      })()
    : undefined;

  return (
    <div className="border-b border-border-subtle/40 last:border-0">
      {/* One link target per row (the title) plus an expand toggle — the row used
          to offer three competing ways to reach the same findings page. */}
      <div className="flex items-center gap-3 px-4 py-3 hover:bg-surface/50">
        <div className="flex shrink-0 flex-col items-center gap-0.5">
          {enriching ? (
            <span className="text-[12px] text-text-3">score unknown</span>
          ) : (
            <ScoreBadge score={c.max_score} band={c.worst_band} />
          )}
        </div>

        <div className="min-w-0 flex-1">
          {/* The row's score is its highest-scored instance's, so the title
              opens that finding; a cluster with no instance id opens its
              instances on the All view, which hides none of them. */}
          {c.top_finding_id ? (
            <Link
              to="/investigate/findings/$id"
              params={{ id: c.top_finding_id }}
              onMouseEnter={() => prefetch(c.top_finding_id!)}
              onFocus={() => prefetch(c.top_finding_id!)}
              className="block truncate text-sm text-text hover:text-teal hover:underline"
            >
              {c.title}
            </Link>
          ) : (
            <Link
              to="/investigate/findings"
              search={findingsListSearch({ q: c.check_id, grouped: false })}
              className="block truncate text-sm text-text hover:text-teal hover:underline"
            >
              {c.title}
            </Link>
          )}
          <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
            {factors.map((f, i) =>
              f.kind === "kev" ? (
                <span key={i} title="Known exploited vulnerability" className="rounded border border-red/30 bg-red/10 px-1 py-0.5 text-[11px] font-medium uppercase text-red">
                  KEV
                </span>
              ) : (
                <span key={i} className="inline-flex items-center gap-1 text-[12px] text-text-3">
                  <span className="rounded bg-teal/10 px-1.5 py-0.5 text-[12px] font-medium tabular-nums text-teal">{fmt(f.count)}</span>
                  {f.label}
                </span>
              )
            )}
            {factors.length > 0 && <span className="text-[12px] text-text-3">·</span>}
            <span className="text-[12px] text-text-3">{timeAgo(c.last_detected)}</span>
          </div>
        </div>

        <button
          onClick={() => setExpanded((v) => !v)}
          className="shrink-0 text-text-2 transition-colors hover:text-text"
          title={expanded ? "Collapse" : "Expand"}
        >
          <ChevronDown
            style={{ width: "14px", height: "14px" }}
            className={`transition-transform duration-150 ${expanded ? "rotate-180" : ""}`}
          />
        </button>
      </div>

      {/* Inline preview */}
      {expanded && (remediationPreview || c.instances > 0) && (
        <div className="border-t border-border-subtle/30 bg-surface/40 px-4 py-2.5">
          {remediationPreview && (
            <p className="text-[13px] leading-relaxed text-text-2">
              <span className="font-medium text-teal">Fix: </span>
              {remediationPreview}
            </p>
          )}
          <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[12px] text-text-3">
            <Link
              to="/investigate/findings"
              search={findingsListSearch({ q: c.check_id, grouped: false })}
              className="text-teal hover:underline"
            >
              View all {fmt(c.instances)} instance{c.instances !== 1 ? "s" : ""} →
            </Link>
            <button
              className="flex items-center gap-1 text-[12px] text-sky hover:underline"
              onClick={(e) => {
                e.stopPropagation();
                const facts = [`Check: ${c.check_id}`, `${c.instances} instance${c.instances !== 1 ? "s" : ""}`];
                if (c.max_score_known) facts.push(`Score: ${c.max_score}`);
                if (c.known_exploited) facts.push("KEV: yes");
                if (fix) facts.push(`Remediation: ${fix.split(/\.\s/)[0]}`);
                openAssistant({ subject: `Finding: ${c.title}`, facts, question: "What is the risk and blast radius?" });
              }}
            >
              <MessageSquare style={{ width: "10px", height: "10px" }} />
              Ask AI →
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function DecisionRow({ decision: d }: { decision: import("../lib/api").Decision }) {
  // Parse outcome from details JSON blob; fall back to action string.
  let outcome = "";
  try { outcome = (JSON.parse(d.details ?? "{}") as { outcome?: string }).outcome ?? ""; } catch { /* ignore */ }

  const meta = OUTCOME_META[outcome];
  const outcomeStyle = meta?.tone ?? "border-border-subtle bg-surface text-text-3";
  const outcomeLabel = meta?.label ?? d.action.slice(0, 12);

  const summary = d.target_title ? `${d.action} on ${d.target_title}` : d.action;
  const summaryShort = summary.length > 72 ? summary.slice(0, 70) + "…" : summary;

  return (
    <Link
      to="/decisions"
      className="flex items-center gap-3 border-b border-border-subtle/40 px-4 py-2.5 transition-colors last:border-0 hover:bg-surface/50"
    >
      <span className="w-16 shrink-0 truncate text-[12px] text-text-3">{d.actor}</span>
      <span className="min-w-0 flex-1 truncate text-[13px] text-text-2">{summaryShort}</span>
      <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[12px] font-medium ${outcomeStyle}`}>
        {outcomeLabel}
      </span>
      <span className="w-16 shrink-0 text-right text-[12px] tabular-nums text-text-3">{timeAgo(d.ts)}</span>
    </Link>
  );
}

// Drift kind presentation: icon + label + colour. new_exposure is the dangerous
// one (an asset just became reachable), removed_exposure is good news.
const DRIFT_KIND: Record<DriftEvent["kind"], { icon: ElementType; label: string; color: string }> = {
  new_exposure:     { icon: ShieldAlert,       label: "Now exposed",   color: "text-red" },
  removed_exposure: { icon: ShieldCheck,       label: "Exposure gone", color: "text-emerald" },
  new_asset:        { icon: Plus,              label: "New asset",     color: "text-teal" },
  changed:          { icon: GitCompareArrows,  label: "Changed",       color: "text-amber" },
};

const DRIFT_KIND_FALLBACK = { icon: ShieldAlert, label: "Changed", color: "text-text-3" };

function DriftRow({ event: e }: { event: DriftEvent }) {
  const kind = DRIFT_KIND[e.kind] ?? DRIFT_KIND_FALLBACK;
  const Icon = kind.icon;

  // Prefer the backend's human explanation; otherwise fall back to type ·
  // account context.
  const detail = e.why
    ? e.why
    : [e.asset_type, e.account_id].filter(Boolean).join(" · ");
  const detailShort = detail.length > 80 ? detail.slice(0, 78) + "…" : detail;
  const nameShort = e.asset_name.length > 40 ? e.asset_name.slice(0, 38) + "…" : e.asset_name;

  return (
    <Link
      to="/investigate/drift"
      className="flex items-center gap-3 border-b border-border-subtle/40 px-4 py-2.5 transition-colors last:border-0 hover:bg-surface/50"
    >
      <Icon className={`h-3.5 w-3.5 shrink-0 ${kind.color}`} />
      <span className={`w-[92px] shrink-0 text-[12px] font-medium ${kind.color}`}>{kind.label}</span>
      <span className="min-w-0 flex-1 truncate text-[13px] text-text">
        {nameShort}
        {detailShort && <span className="text-text-3"> — {detailShort}</span>}
      </span>
      {e.findings_count > 0 && e.max_score > 0 && (
        <span className="shrink-0"><ScoreBadge score={e.max_score} band={scoreToBand(e.max_score)} /></span>
      )}
      <span className="w-14 shrink-0 text-right text-[12px] tabular-nums text-text-3">{timeAgo(e.detected_at)}</span>
    </Link>
  );
}

// ActionCard is one of the two doors at the top of Home: one big number, one
// plain sentence, one call to action. Amber framing when work exists, quiet
// emerald when the answer is "nothing".
function ActionCard({
  value, headline, sub, zeroHeadline, zeroSub, cta, href, search, icon: Icon, zero, state, errorLabel, caution = false,
}: {
  value: string;
  headline: string;
  sub: string;
  zeroHeadline: string;
  zeroSub: string;
  cta: string;
  href: string;
  // search narrows the destination to the set the number counts.
  search?: Record<string, string | boolean>;
  icon: ElementType;
  zero: boolean;
  state: "loading" | "ready" | "error";
  errorLabel: string;
  // caution: the zero state is not an all-clear (data still arriving), so it
  // keeps the amber framing.
  caution?: boolean;
}) {
  if (state !== "ready") {
    const failed = state === "error";
    return (
      <Link
        to={href}
        search={search}
        className={`flex items-center gap-4 rounded-xl border px-4 py-4 transition-colors ${failed ? "border-red/30 bg-red/10" : "border-border-subtle"}`}
      >
        <Icon className={`h-5 w-5 shrink-0 ${failed ? "text-red" : "text-text-3"}`} />
        {failed ? <span className="text-[15px] font-medium text-red">{errorLabel}</span> :
          <span aria-busy="true" aria-label="Loading action" className="min-w-0 flex-1 space-y-2"><span className="sr-only">Loading…</span><Skeleton className="h-6 w-2/3" /><Skeleton className="h-4 w-full" /></span>}
      </Link>
    );
  }
  const calm = zero && !caution;
  const frame = calm
    ? "border-emerald/25 hover:bg-emerald/5"
    : "border-amber/40 bg-amber/5 hover:bg-amber/10";
  const valueColor = calm ? "text-emerald" : "text-amber";
  return (
    <Link to={href} search={search} className={`flex items-center gap-4 rounded-xl border px-4 py-4 transition-colors ${frame}`}>
      <Icon className={`h-5 w-5 shrink-0 ${valueColor}`} />
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-baseline gap-x-2">
          {!zero && value !== "" && (
            <span className={`font-display text-3xl font-semibold leading-none tabular-nums ${valueColor}`}>{value}</span>
          )}
          <span className={`text-[15px] font-medium ${calm ? "text-emerald" : zero ? "text-amber" : "text-text"}`}>
            {zero ? zeroHeadline : headline}
          </span>
        </span>
        <span className="mt-1 block text-[13px] leading-snug text-text-2">{zero ? zeroSub : sub}</span>
      </span>
      {!zero && <span className={`shrink-0 text-[13px] font-medium ${valueColor}`}>{cta} →</span>}
    </Link>
  );
}

// LoopLink — one segment of the Sense → Correlate → Decide → Learn footer.
function LoopLink({ name, fact, href }: { name: string; fact: string; href: string }) {
  return (
    <Link to={href} className="group inline-flex items-baseline gap-1.5 hover:text-text">
      <span className="font-medium text-text-2 group-hover:text-teal">{name}</span>
      <span className="tabular-nums">{fact}</span>
    </Link>
  );
}

// MetricCard — one number, one sentence-case label, one optional quiet sub-line.
// `error` renders a request failure — visually distinct from both a healthy
// value and the "still loading" placeholder ("—"), so a failed fetch never
// looks like a query that just hasn't returned yet. A red exclamation reads as
// "something is wrong" in a way "—" does not.
function MetricCard({
  value, label, sub, accent, href, search, error, errorLabel, loading,
}: {
  value: string;
  label: string;
  sub?: string;
  accent: "red" | "amber" | "emerald" | "teal" | "text";
  href: string;
  search?: Record<string, string>;
  error?: boolean;
  errorLabel?: string;
  loading?: boolean;
}) {
  const effectiveAccent = error ? "red" : accent;
  const valueColor = {
    red: "text-red", amber: "text-amber", emerald: "text-emerald",
    teal: "text-teal", text: "text-text",
  }[effectiveAccent];
  const accentBg = {
    red: "bg-red", amber: "bg-amber", emerald: "bg-emerald",
    teal: "bg-teal", text: "bg-border-subtle",
  }[effectiveAccent];
  return (
    <Link to={href} search={search} className="glass card-hover relative block overflow-hidden rounded-xl p-4">
      {/* Left accent bar */}
      <div className={`absolute bottom-3 left-0 top-3 w-0.5 rounded-full ${accentBg} opacity-70`} />
      <div className="pl-3">
        <div className={`font-display text-2xl font-semibold leading-none tabular-nums ${valueColor}`} aria-busy={loading || undefined}>
          {loading ? <><span className="sr-only">Loading…</span><Skeleton className="h-6 w-16" /></> : error ? "!" : value}
        </div>
        <div className="mt-1.5 text-[13px] leading-snug text-text-2">{label}</div>
        {(error || sub) && (
          <div className="mt-1 text-[12px] text-text-3">
            {error ? <span className="text-red">{errorLabel ?? "Failed to load"}</span> : sub}
          </div>
        )}
      </div>
    </Link>
  );
}
