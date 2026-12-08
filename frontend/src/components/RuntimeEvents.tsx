import type { RuntimeEventSummary } from "../lib/api";
import { useAssetRuntimeEvents } from "../lib/queries";
import { timeAgo } from "../lib/format";

// Kubernetes asset types a sensor event can be attached to: workloads, pods and
// the cluster itself (host-level events).
const EVENT_TYPES = ["k8s_deployment", "k8s_statefulset", "k8s_daemonset", "k8s_job", "k8s_pod", "k8s_cluster"];

export function canReceiveRuntimeEvents(type?: string): boolean {
  return !!type && EVENT_TYPES.includes(type);
}

// RuntimeEvents shows what the customer's own runtime sensor (Falco, Tetragon)
// reported for an asset in the last 7 days. The rows are samples, never counts,
// and are context only: they do not change a score. Their text comes from
// inside the workload, so it is rendered as plain text.
export function RuntimeEvents({ assetId }: { assetId: string }) {
  const q = useAssetRuntimeEvents(assetId);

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
          {q.data.events.map((e) => (
            <EventRow key={`${e.source}/${e.rule}`} event={e} />
          ))}
        </ul>
      )}
      {q.data?.has_more && (
        <span className="text-[11px] text-text-3">
          Showing the {q.data.events.length} most recently seen rules. More exist, so this list is not complete.
        </span>
      )}
    </div>
  );
}

function EventRow({ event: e }: { event: RuntimeEventSummary }) {
  const l = e.latest;
  const where = [l.pod, l.container, l.binary].filter(Boolean).join(" · ");
  const sample = [l.args, l.message].filter(Boolean).join("\n");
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
      {sample && (
        <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded border border-border-subtle bg-surface-2 p-2 font-mono text-[11px] text-text-2">
          {sample}
        </pre>
      )}
    </li>
  );
}
