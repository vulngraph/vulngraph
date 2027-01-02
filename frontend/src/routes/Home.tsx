import { type ElementType } from "react";
import { Link } from "@tanstack/react-router";
import { ShieldAlert, ShieldCheck, Plus, GitCompareArrows } from "lucide-react";
import { WorkerCapacityNotice } from "../components/WorkerCapacityNotice";
import { ConnectSourceNotice } from "../components/ConnectSourceNotice";
import { ScoreBadge } from "../components/ui";
import {
  useCompliance,
  useConnectors,
  useDriftEvents,
  useDriftView,
  useFindingSummary,
  useGraphStatus,
  useQueueSummary,
  useRecentDecisions,
  type DriftEvent,
} from "../lib/queries";
import { OUTCOME_META } from "../lib/actions";
import {
  timeAgo as timeAgoBase,
  scoreToBand,
  SCORE_THRESHOLDS,
} from "../lib/format";
import { countConnectorHealth } from "../lib/connectorHealth";
import { mergeDriftReads } from "../lib/driftCounts";
import { findingsListSearch } from "../lib/findingLinks";

const fmt = (n: number) => n.toLocaleString("en-US");
const timeAgo = (iso?: string) => timeAgoBase(iso, "compact");

export function Home() {
  const summary = useFindingSummary();
  const compliance = useCompliance();
  const connectors = useConnectors();
  const decisions = useRecentDecisions(3);
  const queue = useQueueSummary();
  const graphStatus = useGraphStatus();
  const drift = useDriftEvents("24h");
  const exposures = useDriftEvents("24h", "new_exposure");
  const changes = useDriftEvents(
    "24h",
    "changed",
    Boolean(drift.data?.truncated) || (drift.data?.events.length ?? 0) >= 200,
  );
  const exposedView = useDriftView({
    since: "24h",
    exposed: true,
    view: "flat",
    limit: 1,
  });
  const firstRun = connectors.isSuccess && connectors.data.length === 0;
  const health = countConnectorHealth(connectors.data ?? []);
  const total = (connectors.data?.length ?? 0) - health.disabled;
  const issues = [
    health.error > 0 && `${fmt(health.error)} failed`,
    health.stale > 0 && `${fmt(health.stale)} stale`,
    health.partial > 0 && `${fmt(health.partial)} partial`,
    health.pending > 0 && `${fmt(health.pending)} pending sync`,
    health.in_progress > 0 && `${fmt(health.in_progress)} in progress`,
    health.interrupted > 0 &&
      `${fmt(health.interrupted)} interrupted, retrying`,
  ]
    .filter(Boolean)
    .join(" · ");
  const lastSync = connectors.data
    ?.map((c) => c.last_synced_at)
    .filter((x): x is string => !!x)
    .sort()
    .at(-1);
  const urgency = summary.data?.by_must_fix_class
    ? (summary.data.by_must_fix_class.must_fix ?? 0)
    : undefined;
  const page = summary.data?.by_band ? (summary.data.by_band.page ?? 0) : undefined;
  const unenriched = summary.data?.unenriched;
  const partial = Boolean(
    queue.data?.truncated ||
    queue.data?.proposals_lower_bound ||
    queue.data?.verdicts_lower_bound,
  );
  const capacity = graphStatus.data?.worker_capacity;
  const showCapacityBanner =
    graphStatus.data?.state === "waiting_for_migrations" ||
    capacity?.state === "throttled" ||
    capacity?.state === "capacity_blocked";
  const controls = compliance.data;
  const controlIssues =
    controls &&
    [
      controls.failing > 0 && `${fmt(controls.failing)} failing`,
      controls.partial > 0 && `${fmt(controls.partial)} partially assessed`,
      controls.not_assessed > 0 && `${fmt(controls.not_assessed)} not assessed`,
    ]
      .filter(Boolean)
      .join(" · ");
  const feed = drift.data?.events ?? [];
  const capped = Boolean(drift.data?.truncated) || feed.length >= 200;
  const ranks: Record<DriftEvent["kind"], number> = {
    new_exposure: 0,
    changed: 1,
    new_asset: 2,
    removed_exposure: 3,
  };
  const ranked = capped
    ? mergeDriftReads(drift.data, exposures.data, changes.data)
    : feed;
  const selected = [...ranked]
    .sort(
      (a, b) =>
        ranks[a.first_recorded ? "new_asset" : a.kind] -
          ranks[b.first_recorded ? "new_asset" : b.kind] ||
        b.detected_at.localeCompare(a.detected_at),
    )
    .slice(0, 3);
  const exposedKind = (kind: string) =>
    exposedView.data?.by_kind.find((b) => b.value === kind)?.count ?? 0;
  const floor = exposedView.data && !exposedView.data.complete ? "+" : "";
  const exposureLabel = !exposedView.data
    ? exposedView.isError
      ? "exposure changes unknown"
      : "exposure changes loading…"
    : [
        exposedKind("new_exposure") > 0 &&
          `${fmt(exposedKind("new_exposure"))}${floor} newly exposed`,
        exposedKind("new_asset") > 0 &&
          `${fmt(exposedKind("new_asset"))}${floor} first seen with a public IP`,
        !exposedView.data.complete && "exposure window incomplete",
      ]
        .filter(Boolean)
        .join(" · ") || "no exposure changes observed";
  return (
    <div className="space-y-6">
      {showCapacityBanner && <WorkerCapacityNotice status={graphStatus.data} />}
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h1 className="font-display text-2xl font-semibold text-text">
          Security posture
        </h1>
        <p className="text-[12px] text-text-3">
          latest sync{" "}
          {connectors.isError
            ? "unknown"
            : connectors.isPending
              ? "loading…"
              : lastSync
                ? timeAgo(lastSync)
                : "never"}
          {issues ? ` · ${issues}` : ""}
        </p>
      </div>
      {firstRun && (
        <ConnectSourceNotice variant="panel" />
      )}
      {(summary.data?.runtime_alerts ?? 0) > 0 && (
        <div className="rounded-lg border border-red/30 bg-red/10 p-3 text-red">
          {fmt(summary.data!.runtime_alerts!)} open runtime alerts from sensors,
          not counted as findings.{" "}
          <Link
            to="/investigate/findings"
            search={findingsListSearch({
              source: "runtime_sensor",
              grouped: false,
            })}
            className="underline"
          >
            Review them →
          </Link>
        </div>
      )}
      <section>
        <h2 className="mb-2 text-[15px] font-semibold text-text">
          Needs attention
        </h2>
        <div className="grid gap-3 sm:grid-cols-2">
          <Link
            to="/investigate/findings"
            search={{ view: "urgent" }}
            className="rounded-xl border border-amber/40 bg-amber/5 p-4"
          >
            <span className="font-medium text-text">
              {summary.isPending
                ? "Loading urgent findings…"
                : summary.isError
                ? "Urgent findings unavailable"
                : urgency === undefined
                  ? "Urgent findings unknown"
                  : `${fmt(urgency)} urgent finding${urgency === 1 ? "" : "s"}`}
            </span>
            {urgency === 0 && (unenriched ?? 0) > 0 && (
              <span className="mt-1 block text-[12px] text-text-2">{fmt(unenriched!)} findings not scored yet — not an all-clear</span>
            )}
            <span className="mt-1 block text-teal">Review findings →</span>
          </Link>
          <Link
            to="/decisions"
            className="rounded-xl border border-border-subtle bg-surface p-4"
          >
            <span className="font-medium text-text">
              Decisions awaiting review
            </span>
            <span className="mt-1 block text-[12px] text-text-2">
              {queue.isError
                ? "Review count unavailable"
                : !queue.data
                  ? "Loading review count…"
                  : partial
                    ? queue.data.decisions_read == null || queue.data.decisions_total == null
                      ? "Review count incomplete · checked count unknown"
                      : `Review count incomplete · ${fmt(queue.data.decisions_read)} of ${fmt(queue.data.decisions_total)} decisions checked`
                    : `${fmt(queue.data.verdicts)} verdicts · ${fmt(queue.data.proposals)} proposals`}
            </span>
            <span className="mt-1 block text-teal">Open queue →</span>
          </Link>
        </div>
        <Link
          to="/investigate/findings"
          search={{ view: "all", band: "page", grouped: false }}
          className="mt-2 inline-block text-[12px] text-text-2 hover:text-teal"
        >
          {summary.isPending
            ? "Loading score count…"
            : summary.isError
            ? "Score count unavailable"
            : page === undefined
              ? "Score count unknown"
              : `${fmt(page)} findings scored ${SCORE_THRESHOLDS.page}+${page === 0 && (unenriched ?? 0) > 0 ? ` (${fmt(unenriched!)} not scored yet)` : ""}`}{" "}
          →
        </Link>
      </section>
      <section className="rounded-lg border border-border-subtle bg-surface p-3">
        <h2 className="mb-2 text-[13px] font-semibold text-text">
          Data coverage
        </h2>
        <div className="flex flex-wrap gap-x-5 gap-y-2 text-[12px] text-text-2">
          {!firstRun && <Link
            to="/settings"
            search={{ sub: "connectors" }}
            className="hover:text-teal"
          >
            Connectors:{" "}
            {connectors.isError
              ? "status unavailable"
              : connectors.isPending
                ? "loading…"
                : issues || `${fmt(health.ok)}/${fmt(total)} synced`}{" "}
            →
          </Link>}
          {unenriched !== undefined && unenriched > 0 && (
            <span>{fmt(unenriched)} awaiting scoring</span>
          )}
          {summary.isError && <span>Scoring status unavailable</span>}
          {!summary.isError &&
            summary.isSuccess &&
            unenriched === undefined && <span>Scoring status unknown</span>}
          {(!firstRun || !controls || controls.total - controls.out_of_scope > 0) && <Link to="/compliance" className="hover:text-teal">
            Benchmark controls:{" "}
            {compliance.isError
              ? "unavailable"
              : !controls
                ? "loading…"
                : controlIssues ||
                  `${fmt(controls.passing)} of ${fmt(controls.total - controls.out_of_scope)} passing`}{" "}
            →
          </Link>}
          {graphStatus.isError && <span>Worker capacity unavailable</span>}
          {graphStatus.isPending && <span>Worker capacity loading…</span>}
          {!showCapacityBanner &&
            capacity &&
            capacity.state !== "ready" &&
            capacity.state !== "busy" && (
              <details>
                <summary className="cursor-pointer">
                  Worker capacity:{" "}
                  {capacity.state === "unknown" ? "unknown" : capacity.state}
                </summary>
                <WorkerCapacityNotice status={graphStatus.data} />
              </details>
            )}
          {!graphStatus.isPending && !graphStatus.isError && !capacity && (
            <span>Worker capacity not reported</span>
          )}
        </div>
      </section>
      <section>
        <SectionHeader
          title="Selected changes · last 24h"
          note={
            drift.isError
              ? "Feed unavailable"
              : !drift.data
                ? "Loading events…"
                : `${fmt(feed.length)}${capped ? "+" : ""} events observed${capped ? " · feed incomplete" : ""} · ${exposureLabel}`
          }
          linkLabel="View all in Drift"
          href="/investigate/drift"
        />
        {selected.length > 0 && (
          <div className="glass overflow-hidden rounded-xl">
            {selected.map((e) => (
              <DriftRow
                key={`${e.kind}:${e.asset_id}:${e.detected_at}`}
                event={e}
              />
            ))}
          </div>
        )}
      </section>
      <section>
        <SectionHeader
          title="Recent decisions"
          note={
            decisions.isError
              ? "Unavailable"
              : decisions.isPending
                ? "Loading…"
                : "What the agent and your team decided"
          }
          linkLabel="View all decisions"
          href="/decisions"
        />
        {(decisions.data?.items?.length ?? 0) > 0 && (
          <div className="glass overflow-hidden rounded-xl">
            {decisions.data!.items.slice(0, 3).map((d) => (
              <DecisionRow key={d.id} decision={d} />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function SectionHeader({
  title,
  note,
  linkLabel,
  href,
  search,
}: {
  title: string;
  note: string;
  linkLabel: string;
  href: string;
  search?: Record<string, string>;
}) {
  return (
    <div className="mb-2.5 flex flex-wrap items-baseline gap-x-2 gap-y-0.5 border-b border-border-subtle pb-2">
      <h2 className="text-[15px] font-semibold text-text">{title}</h2>
      <span className="text-[12px] text-text-3">{note}</span>
      <Link
        to={href}
        search={search}
        className="ml-auto shrink-0 text-[13px] text-teal hover:underline"
      >
        {linkLabel} →
      </Link>
    </div>
  );
}

function DecisionRow({
  decision: d,
}: {
  decision: import("../lib/api").Decision;
}) {
  // Parse outcome from details JSON blob; fall back to action string.
  let outcome = "";
  try {
    outcome =
      (JSON.parse(d.details ?? "{}") as { outcome?: string }).outcome ?? "";
  } catch {
    /* ignore */
  }

  const meta = OUTCOME_META[outcome];
  const outcomeStyle =
    meta?.tone ?? "border-border-subtle bg-surface text-text-3";
  const outcomeLabel = meta?.label ?? d.action.slice(0, 12);

  const summary = d.target_title
    ? `${d.action} on ${d.target_title}`
    : d.action;
  const summaryShort =
    summary.length > 72 ? summary.slice(0, 70) + "…" : summary;

  return (
    <Link
      to="/decisions"
      className="flex items-center gap-3 border-b border-border-subtle/40 px-4 py-2.5 transition-colors last:border-0 hover:bg-surface/50"
    >
      <span className="w-16 shrink-0 truncate text-[12px] text-text-3">
        {d.actor}
      </span>
      <span className="min-w-0 flex-1 truncate text-[13px] text-text-2">
        {summaryShort}
      </span>
      <span
        className={`shrink-0 rounded border px-1.5 py-0.5 text-[12px] font-medium ${outcomeStyle}`}
      >
        {outcomeLabel}
      </span>
      <span className="w-16 shrink-0 text-right text-[12px] tabular-nums text-text-3">
        {timeAgo(d.ts)}
      </span>
    </Link>
  );
}

// Drift kind presentation: icon + label + colour. new_exposure is the dangerous
// one (an asset just became reachable), removed_exposure is good news.
const DRIFT_KIND: Record<
  DriftEvent["kind"],
  { icon: ElementType; label: string; color: string }
> = {
  new_exposure: { icon: ShieldAlert, label: "Now exposed", color: "text-red" },
  removed_exposure: {
    icon: ShieldCheck,
    label: "Exposure gone",
    color: "text-emerald",
  },
  new_asset: { icon: Plus, label: "New asset", color: "text-teal" },
  changed: { icon: GitCompareArrows, label: "Changed", color: "text-amber" },
};

const DRIFT_KIND_FALLBACK = {
  icon: ShieldAlert,
  label: "Changed",
  color: "text-text-3",
};

function DriftRow({ event: e }: { event: DriftEvent }) {
  const kind =
    DRIFT_KIND[e.first_recorded ? "new_asset" : e.kind] ?? DRIFT_KIND_FALLBACK;
  const Icon = kind.icon;

  // Prefer the backend's human explanation; otherwise fall back to type ·
  // account context.
  const detail = e.why
    ? e.why
    : [e.asset_type, e.account_id].filter(Boolean).join(" · ");
  const detailShort = detail.length > 80 ? detail.slice(0, 78) + "…" : detail;
  const nameShort =
    e.asset_name.length > 40 ? e.asset_name.slice(0, 38) + "…" : e.asset_name;

  return (
    <Link
      to="/investigate/assets/$id"
      params={{ id: e.asset_id }}
      className="flex items-center gap-3 border-b border-border-subtle/40 px-4 py-2.5 transition-colors last:border-0 hover:bg-surface/50"
    >
      <Icon className={`h-3.5 w-3.5 shrink-0 ${kind.color}`} />
      <span
        className={`w-[92px] shrink-0 text-[12px] font-medium ${kind.color}`}
      >
        {kind.label}
      </span>
      <span className="min-w-0 flex-1 truncate text-[13px] text-text">
        {nameShort}
        {detailShort && <span className="text-text-3"> — {detailShort}</span>}
      </span>
      {e.findings_count > 0 && e.max_score > 0 && (
        <span className="shrink-0">
          <ScoreBadge score={e.max_score} band={scoreToBand(e.max_score)} />
        </span>
      )}
      <span className="w-14 shrink-0 text-right text-[12px] tabular-nums text-text-3">
        {timeAgo(e.detected_at)}
      </span>
    </Link>
  );
}
