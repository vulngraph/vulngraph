import { Fragment, useCallback, useEffect, useId, useState } from "react";
import { ChevronRight } from "lucide-react";
import type { AssetRuntimeEvents, RuntimeEventSummary } from "../lib/api";
import { openAssistant } from "../lib/assistant";
import { useAssetRuntimeEvents, useIsAdmin } from "../lib/queries";
import { timeAgo } from "../lib/format";
import {
  FALCO_ORDER,
  activityCells,
  expectedKind,
  expectedLast,
  impactLines,
  ruleTitle,
  seenBeforeLine,
  severityTone,
  signalContext,
  whatHappened,
  type SeverityTone,
} from "../lib/runtimeEvents";
import { ClearExpectedButton, ExpectedChip, ExpectedLine, MarkExpectedForm } from "./RuntimeExpected";
import { SeverityBadge } from "./ui";

// Kubernetes asset types a sensor event can be attached to: workloads, pods and
// the cluster itself (host-level events).
const EVENT_TYPES = ["k8s_deployment", "k8s_statefulset", "k8s_daemonset", "k8s_job", "k8s_pod", "k8s_cluster"];

// Rules shown before "Show all".
const COLLAPSED_RULES = 3;

export function canReceiveRuntimeEvents(type?: string): boolean {
  return !!type && EVENT_TYPES.includes(type);
}

// Accent per severity: the card's left edge and the strip's cells.
const ACCENT: Record<SeverityTone | "none", { edge: string; cell: string; cellFull: string }> = {
  critical: { edge: "border-l-red", cell: "bg-red/60", cellFull: "bg-red" },
  high: { edge: "border-l-orange", cell: "bg-orange/60", cellFull: "bg-orange" },
  medium: { edge: "border-l-amber", cell: "bg-amber/60", cellFull: "bg-amber" },
  low: { edge: "border-l-sky", cell: "bg-sky/60", cellFull: "bg-sky" },
  info: { edge: "border-l-text-3", cell: "bg-text-2/50", cellFull: "bg-text-2" },
  none: { edge: "border-l-border-strong", cell: "bg-text-2/50", cellFull: "bg-text-2" },
};

// RuntimeEvents shows what the customer's own runtime sensor (Falco, Tetragon,
// Sysdig Secure, GuardDuty) reported for an asset in the last 7 days. The rows are samples, never counts,
// and are context only: they do not change a score. Their text comes from
// inside the workload, so it is rendered as plain text.
// A new asset gets a fresh panel: no draft, expanded state or mutation error of
// the previous asset's cards can carry over, even for the same rule.
export function RuntimeEvents(props: { assetId: string; assetName?: string }) {
  return <RuntimeEventsPanel key={props.assetId} {...props} />;
}

// useNow is the panel's one clock. It re-renders, and refetches, at the next
// moment a mark's expiry passes, so an open page stops showing a lapsed mark as
// expected.
function useNow(expiries: string[], onExpire: () => void): number {
  const [now, setNow] = useState(() => Date.now());
  const key = expiries.join("|");
  useEffect(() => {
    const t = Date.now();
    const times = key ? key.split("|").map((x) => new Date(x).getTime()).filter((x) => !Number.isNaN(x)) : [];
    if (times.some((x) => x > now && x <= t)) {
      setNow(t);
      return;
    }
    const next = Math.min(...times.filter((x) => x > t));
    if (!Number.isFinite(next)) return;
    const id = setTimeout(() => {
      setNow(Date.now());
      onExpire();
    }, Math.min(next - t + 50, MAX_TIMER_MS));
    return () => clearTimeout(id);
  }, [key, now, onExpire]);
  return now;
}

// setTimeout takes at most 2^31-1 ms.
const MAX_TIMER_MS = 2 ** 31 - 1;

function RuntimeEventsPanel({ assetId, assetName }: { assetId: string; assetName?: string }) {
  const q = useAssetRuntimeEvents(assetId);
  const isAdmin = useIsAdmin();
  const [expanded, setExpanded] = useState(false);
  const { refetch } = q;
  const onExpire = useCallback(() => void refetch(), [refetch]);
  const now = useNow(
    (q.data?.events ?? []).flatMap((e) => (e.expected ? [e.expected.expires_at] : [])),
    onExpire,
  );
  const events = expectedLast(q.data?.events ?? [], now);
  const shown = expanded ? events : events.slice(0, COLLAPSED_RULES);
  const marksKnown = q.data?.expectations_known !== false;
  const expectedCount = events.filter((e) => expectedKind(e, now) === "expected").length;
  const firstExpected = events.findIndex((e) => expectedKind(e, now) === "expected");

  return (
    <div className="flex flex-col gap-2.5">
      {events.length > 0 && <Summary events={events} more={!!q.data?.has_more} />}
      {events.length > 0 && <Impact impact={q.data?.impact} />}
      <p className="text-[11px] text-text-3">
        Samples reported by your runtime sensor. Context only: they do not change scores.
      </p>
      {q.isLoading && <span className="text-[11px] text-text-3">Loading runtime events…</span>}
      {q.isError && (
        <span role="alert" className="text-[11px] text-red">
          Could not load runtime events: {(q.error as Error).message}
        </span>
      )}
      {q.data && !marksKnown && (
        <span role="status" className="text-[11px] text-amber">
          Expected marks could not be loaded, so no rule is shown as expected.
        </span>
      )}
      {q.data && q.data.events.length === 0 && (
        <span className="text-[11px] text-text-3">
          No runtime events in the last {q.data.window_days} days. Sensor coverage is unknown; this does not show the workload was quiet.
        </span>
      )}
      {q.data && q.data.events.length > 0 && !q.data.coverage_known && (
        <span className="text-[11px] text-text-3">Sensor coverage over this window is unknown.</span>
      )}
      {events.length > 0 && (
        <ul className="flex flex-col gap-2">
          {shown.map((e, i) => (
            <Fragment key={`${e.source}/${e.rule}`}>
              {i === firstExpected && (
                <li role="separator" className="pt-1 text-[11px] font-medium uppercase text-text-3">
                  Expected ({expectedCount})
                </li>
              )}
              <EventCard
                event={e}
                assetId={assetId}
                markAssetId={q.data?.mark_asset_id || assetId}
                assetName={assetName}
                isAdmin={isAdmin && marksKnown}
                marksKnown={marksKnown}
                nowMs={now}
              />
            </Fragment>
          ))}
        </ul>
      )}
      {events.length > COLLAPSED_RULES && (
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          className="self-start text-[11px] text-teal hover:underline"
        >
          {expanded ? "Show fewer" : `Show all ${events.length}`}
        </button>
      )}
      {q.data?.has_more && (
        <span className="text-[11px] text-text-3">
          Showing the first {q.data.events.length} rules, most severe first. More exist, so this list is not complete.
        </span>
      )}
    </div>
  );
}

const SOURCE_LABEL: Record<string, string> = {
  falco: "Falco",
  tetragon: "Tetragon",
  sysdig: "Sysdig Secure",
  guardduty: "GuardDuty",
  // Not a sensor: Vulngraph's own check of a sensor's exec against the image.
  vulngraph_drift: "Vulngraph drift check",
};

// Impact says what the sampled containers run and how exposed the asset is,
// from the graph, so a person sees what an event hit without leaving the page.
function Impact({ impact }: { impact: AssetRuntimeEvents["impact"] }) {
  const lines = impactLines(impact);
  if (lines.length === 0) return null;
  return (
    <ul aria-label="What these events hit" className="flex flex-col gap-0.5 text-[11px] text-text-2">
      {lines.map((l) => (
        <li key={l}>{l}</li>
      ))}
    </ul>
  );
}

function SourceBadge({ source }: { source: string }) {
  return (
    <span className="rounded border border-border-subtle bg-surface-2 px-1.5 py-0.5 text-[11px] text-text-3">
      {SOURCE_LABEL[source] ?? source}
    </span>
  );
}

// Summary is the panel's one-line account: rules, severities, sensors, newest.
function Summary({ events, more }: { events: RuntimeEventSummary[]; more: boolean }) {
  const counts = new Map<string, number>();
  let unknown = 0;
  for (const e of events) {
    const sev = (e.severity ?? "").trim().toLowerCase();
    if (severityTone(sev)) counts.set(sev, (counts.get(sev) ?? 0) + 1);
    else unknown++;
  }
  const levels = FALCO_ORDER.filter((l) => counts.has(l));
  const sources = [...new Set(events.map((e) => e.source))].map((s) => SOURCE_LABEL[s] ?? s);
  const newest = events.reduce((a, e) => (e.last_seen > a ? e.last_seen : a), events[0].last_seen);
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[12px] text-text-2">
      <span className="font-medium text-text">
        {events.length}
        {more ? "+" : ""} {events.length === 1 && !more ? "rule" : "rules"}
      </span>
      {levels.map((l) => (
        <span key={l} className="inline-flex items-center gap-1">
          <SeverityBadge severity={severityTone(l) as SeverityTone} label={l} />
          <span className="tabular-nums">{counts.get(l)}</span>
        </span>
      ))}
      {unknown > 0 && (
        <span className="inline-flex items-center gap-1">
          <span className="inline-flex rounded border border-border-subtle bg-surface px-1.5 py-0.5 text-[11px] font-medium uppercase text-text-3">
            no severity
          </span>
          <span className="tabular-nums">{unknown}</span>
        </span>
      )}
      <span className="text-text-3">{sources.join(", ")}</span>
      <span className="text-text-3" title={new Date(newest).toLocaleString()}>
        last seen {timeAgo(newest)}
      </span>
    </div>
  );
}

// commandLine is the binary followed by its arguments, without repeating the
// binary when the arguments already start with it (Falco's proc.cmdline does).
export function commandLine(binary?: string, args?: string): string {
  const a = (args ?? "").trim();
  if (!binary) return a;
  const first = a.split(/\s+/)[0] ?? "";
  const base = (p: string) => p.slice(p.lastIndexOf("/") + 1);
  if (first !== "" && (first === binary || base(first) === base(binary))) return a;
  return [binary, a].filter(Boolean).join(" ");
}

function EventCard({
  event: e,
  assetId,
  markAssetId,
  assetName,
  isAdmin,
  marksKnown,
  nowMs,
}: {
  event: RuntimeEventSummary;
  assetId: string;
  markAssetId: string;
  assetName?: string;
  isAdmin: boolean;
  marksKnown: boolean;
  nowMs: number;
}) {
  const l = e.latest;
  const kind = expectedKind(e, nowMs);
  const quiet = kind === "expected";
  const tone = severityTone(e.severity);
  const accent = ACCENT[tone ?? "none"];
  const { title, raw } = ruleTitle(e.source, e.rule);
  const what = whatHappened(e.source, e.rule, l);
  const cmd = commandLine(l.binary, l.args);
  const chips: [string, string | undefined][] = [
    ["pod", l.pod],
    ["container", l.container],
    ["image", l.image],
    ["node", l.node],
  ];
  const detailsId = useId();
  const [open, setOpen] = useState(false);
  const [marking, setMarking] = useState(false);
  const askAI = () =>
    openAssistant({
      question: "Explain this runtime signal and tell me what to do next.",
      context: signalContext({ assetId, assetName, event: e, command: cmd, marksKnown, nowMs }),
    });
  return (
    <li
      className={`rounded-lg border border-l-[3px] border-border-subtle p-3 ${accent.edge} ${
        quiet ? "bg-surface-2/60" : "bg-surface"
      }`}
    >
      <div className={quiet ? "opacity-80 transition-opacity focus-within:opacity-100 hover:opacity-100" : ""}>
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
          <div className="min-w-0 flex-1 basis-56">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="break-words text-[13px] font-medium text-text">{title}</span>
              {raw && <span className="font-mono text-[11px] text-text-3">{raw}</span>}
              <SourceBadge source={e.source} />
              {tone && <SeverityBadge severity={tone} label={e.severity} />}
              {quiet && <ExpectedChip />}
            </div>
            <p className="mt-0.5 text-[11px] text-text-3">{seenBeforeLine(e)}</p>
            {what && what !== title && <p className="mt-1 break-words text-[12px] text-text-2">{what}</p>}
          </div>
          <div className="flex shrink-0 flex-row flex-wrap items-center gap-x-3 gap-y-1 sm:flex-col sm:items-end sm:gap-1.5">
            <time
              dateTime={e.last_seen}
              className="text-[11px] text-text-3"
              title={`last seen ${new Date(e.last_seen).toLocaleString()}, first sampled ${new Date(e.first_seen).toLocaleString()}`}
            >
              last seen {timeAgo(e.last_seen)}
            </time>
            <ActivityStrip hours={e.active_hour_starts} activeHours={e.active_hours} tone={tone} />
          </div>
        </div>
        <ExpectedLine viewedAssetId={assetId} event={e} isAdmin={isAdmin} nowMs={nowMs} />
        {cmd && (
          <pre
            title={cmd}
            className="mt-1.5 truncate rounded border border-border-subtle bg-surface-2 px-2 py-1 font-mono text-[11px] text-text-2"
          >
            {cmd}
          </pre>
        )}
        <div className="mt-2 flex flex-wrap items-center gap-1">
          {chips.map(([k, v]) =>
            v ? (
              <span
                key={k}
                title={`${k}: ${v}`}
                className="inline-flex max-w-full items-baseline gap-1 rounded bg-surface-2 px-1.5 py-0.5 text-[11px] text-text-2"
              >
                <span className="shrink-0 text-text-3">{k}</span>
                <span className="min-w-0 max-w-[16rem] truncate">{v}</span>
              </span>
            ) : null,
          )}
          <span className="ml-auto flex items-center gap-3">
            <button
              type="button"
              onClick={askAI}
              aria-label={`Ask AI about ${title}`}
              className="text-[11px] text-teal hover:underline"
            >
              Ask AI →
            </button>
            {isAdmin && kind === "expected" && <ClearExpectedButton event={e} />}
            {isAdmin && kind !== "expected" && kind !== "suggested" && !marking && (
              <button
                type="button"
                onClick={() => setMarking(true)}
                aria-label={`Mark ${title} as expected`}
                className="text-[11px] text-text-2 hover:underline"
              >
                Mark as expected
              </button>
            )}
            <button
              type="button"
              onClick={() => setOpen((v) => !v)}
              aria-expanded={open}
              aria-controls={detailsId}
              aria-label={`Details for ${title}`}
              className="inline-flex items-center gap-0.5 text-[11px] text-teal hover:underline"
            >
              <ChevronRight aria-hidden className={`h-3 w-3 transition-transform ${open ? "rotate-90" : ""}`} />
              Details
            </button>
          </span>
        </div>
        {marking && (
          <MarkExpectedForm
            viewedAssetId={assetId}
            markAssetId={markAssetId}
            event={e}
            onDone={() => setMarking(false)}
          />
        )}
        {open && <Details id={detailsId} event={e} />}
      </div>
    </li>
  );
}

// Details lists every field of the newest sample, and the message exactly as
// the sensor sent it.
function Details({ id, event: e }: { id: string; event: RuntimeEventSummary }) {
  const l = e.latest;
  const rows: [string, string | undefined][] = [
    ["Sensor", SOURCE_LABEL[e.source] ?? e.source],
    ["Rule", e.rule],
    ["Severity", e.latest_severity ? `${e.severity ?? "none stated"} (latest: ${e.latest_severity})` : e.severity],
    ["Namespace", l.namespace],
    ["Pod", l.pod],
    ["Container", l.container],
    ["Image", l.image],
    ["Node", l.node],
    ["Binary", l.binary],
    ["Arguments", l.args],
    ["First sampled", new Date(e.first_seen).toLocaleString()],
    ["Last seen", new Date(e.last_seen).toLocaleString()],
    ["Active days", e.active_days === undefined ? undefined : String(e.active_days)],
    ["Active hours", String(e.active_hours)],
    ["Message", l.message],
  ];
  return (
    <dl id={id} className="mt-2 grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-1 rounded border border-border-subtle bg-surface-2 p-2 text-[11px]">
      {rows.map(([k, v]) =>
        v ? (
          <div key={k} className="contents">
            <dt className="text-text-3">{k}</dt>
            <dd className="whitespace-pre-wrap break-words font-mono text-text-2">{v}</dd>
          </div>
        ) : null,
      )}
    </dl>
  );
}

// ActivityStrip draws the week as 28 six-hour cells, oldest first, with a gap
// between days. A cell's opacity says how many of its six hours kept a sample.
function ActivityStrip({ hours, activeHours, tone }: { hours?: string[]; activeHours: number; tone?: SeverityTone }) {
  const cells = activityCells(hours);
  const accent = ACCENT[tone ?? "none"];
  const label = `Active in ${activeHours} ${activeHours === 1 ? "hour" : "hours"} of the last 7 days`;
  return (
    <span role="img" aria-label={label} title={label} className="flex h-5 w-[140px] items-stretch gap-px">
      {cells.map((n, i) => (
        <span
          key={i}
          className={`flex-1 rounded-[1px] ${i % 4 === 0 && i > 0 ? "ml-[2px]" : ""} ${
            n === 0 ? "bg-surface-3" : n < 3 ? accent.cell : accent.cellFull
          }`}
        />
      ))}
    </span>
  );
}
