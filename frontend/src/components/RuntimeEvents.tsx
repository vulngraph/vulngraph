import { useEffect, useRef, useState } from "react";
import type { RuntimeEventSummary } from "../lib/api";
import { useAssetRuntimeEvents } from "../lib/queries";
import { timeAgo } from "../lib/format";

// Kubernetes asset types a sensor event can be attached to: workloads, pods and
// the cluster itself (host-level events).
const EVENT_TYPES = ["k8s_deployment", "k8s_statefulset", "k8s_daemonset", "k8s_job", "k8s_pod", "k8s_cluster"];

// Rules shown before "Show all".
const COLLAPSED_RULES = 3;

// A message is clamped to this many lines until the reader asks for the rest.
const MESSAGE_LINES = 4;

export function canReceiveRuntimeEvents(type?: string): boolean {
  return !!type && EVENT_TYPES.includes(type);
}

// RuntimeEvents shows what the customer's own runtime sensor (Falco, Tetragon)
// reported for an asset in the last 7 days. The rows are samples, never counts,
// and are context only: they do not change a score. Their text comes from
// inside the workload, so it is rendered as plain text.
export function RuntimeEvents({ assetId }: { assetId: string }) {
  const q = useAssetRuntimeEvents(assetId);
  const [expanded, setExpanded] = useState(false);
  useEffect(() => setExpanded(false), [assetId]);
  const events = q.data?.events ?? [];
  const shown = expanded ? events : events.slice(0, COLLAPSED_RULES);

  return (
    <div className="flex flex-col gap-2">
      <p className="text-[11px] text-text-3">
        Samples reported by your runtime sensor. Context only: they do not change scores.
      </p>
      {q.isLoading && <span className="text-[11px] text-text-3">Loading runtime events…</span>}
      {q.isError && (
        <span role="alert" className="text-[11px] text-red">
          Could not load runtime events: {(q.error as Error).message}
        </span>
      )}
      {q.data && q.data.events.length === 0 && (
        <span className="text-[11px] text-text-3">
          No runtime events in the last {q.data.window_days} days. That does not show the workload was quiet.
        </span>
      )}
      {q.data && q.data.events.length > 0 && (
        <ul className="flex flex-col gap-2">
          {shown.map((e) => (
            <EventRow key={`${e.source}/${e.rule}`} event={e} />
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

function EventRow({ event: e }: { event: RuntimeEventSummary }) {
  const l = e.latest;
  const where = [l.pod, l.container].filter(Boolean).join(" · ");
  const cmd = commandLine(l.binary, l.args);
  return (
    <li className="rounded-lg border border-border-subtle bg-surface p-2.5">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="break-words text-[12px] font-medium text-text">{e.rule}</span>
        <span className="rounded border border-border-subtle bg-surface-2 px-1 py-0.5 text-[11px] uppercase text-text-3">
          {e.source}
        </span>
        {e.severity && <span className="text-[11px] text-text-2">{e.severity}</span>}
        <span
          className="ml-auto text-[11px] text-text-3"
          title={`first sampled ${new Date(e.first_seen).toLocaleString()}, last ${new Date(e.last_seen).toLocaleString()}`}
        >
          last seen {timeAgo(e.last_seen)} · {e.active_hours} active {e.active_hours === 1 ? "hour" : "hours"}
        </span>
      </div>
      {where && <div className="mt-1 break-words text-[11px] text-text-3">{where}</div>}
      {(cmd || l.message) && (
        <div className="mt-1.5 rounded border border-border-subtle bg-surface-2 p-2 font-mono text-[11px] text-text-2">
          {cmd && <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words">{cmd}</pre>}
          {l.message && <Message text={l.message} rule={e.rule} spaced={!!cmd} />}
        </div>
      )}
    </li>
  );
}

// Message clamps long text to MESSAGE_LINES lines. Whether it overflows is
// measured, because the width decides it, and a very long text is offered the
// toggle without a measurement.
function Message({ text, rule, spaced }: { text: string; rule: string; spaced: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [overflows, setOverflows] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (el && !open) setOverflows(el.scrollHeight > el.clientHeight + 1);
  }, [text, open]);
  const long = overflows || text.length > 320 || text.split("\n").length > MESSAGE_LINES;
  return (
    <div className={spaced ? "mt-1.5" : ""}>
      <div
        ref={ref}
        className={`whitespace-pre-wrap break-words ${open ? "" : "line-clamp-4"}`}
      >
        {text}
      </div>
      {long && (
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-label={`${open ? "Show less" : "Show more"} of the message for ${rule}`}
          className="mt-1 font-sans text-[11px] text-teal hover:underline"
        >
          {open ? "Show less" : "Show more"}
        </button>
      )}
    </div>
  );
}
