import type { GraphStatus } from "../lib/api";
import { graphFreshnessText } from "./GraphFreshness";

export function WorkerCapacityNotice({ status }: { status: GraphStatus | undefined }) {
  if (status?.state === "waiting_for_migrations") return <MigrationWaitNotice pending={status.pending_migrations} />;
  const capacity = status?.worker_capacity;
  // busy is every slot at its configured cap in use: work waits its turn and
  // nothing is limiting it, so it is no reason for a banner.
  if (!capacity || capacity.state === "ready" || capacity.state === "busy") return null;
  // An engine that runs no sync or enrich work cannot read those lanes'
  // capacity by design (a split deployment): no alarm on every page load, but
  // a quiet note, so the gap is said rather than read as a worker keeping up.
  if (capacity.state === "unknown" && capacity.measured_elsewhere) {
    return (
      <p role="note" className="my-2 text-[11px] text-text-3">
        Worker capacity is measured on the sync and enrich worker pools and is not read here, so this page cannot say whether they are keeping up.
      </p>
    );
  }
  const heading = capacity.state === "capacity_blocked"
    ? "Graph refresh is waiting for memory"
    : capacity.state === "unknown"
      ? "Worker capacity cannot be measured"
      : capacity.state === "unmanaged"
        ? "Worker memory protection is not configured"
        : "Background updates are being throttled";
  // Pending work is claimed only when the reading counts some: an unknown
  // reading's zeros mean nothing, either way.
  const pending = capacity.state !== "unknown" && (capacity.deferred > 0 || capacity.waiting > 0);
  return (
    <aside role="status" className="my-3 rounded-lg border border-border-subtle bg-surface-2 p-3 text-sm text-text-2">
      <p className="font-medium text-text">{heading}</p>
      <p>{capacity.reason}.</p>
      <p className="mt-1 text-xs text-text-3">
        {pending && `${pendingText(capacity.waiting, capacity.deferred)} `}
        A serving graph can lag the latest observations.{" "}
        {graphFreshnessText(status)?.text ?? "No build time is reported, so how far it lags is unknown"}.
      </p>
    </aside>
  );
}

function pendingText(waiting: number, deferred: number): string {
  const parts = [];
  if (waiting > 0) parts.push(`${waiting.toLocaleString()} waiting`);
  if (deferred > 0) parts.push(`${deferred.toLocaleString()} returned to the queue`);
  return `Queued work is pending (${parts.join(", ")}).`;
}

function MigrationWaitNotice({ pending }: { pending: string[] | undefined }) {
  return (
    <aside role="alert" className="my-3 rounded-lg border border-border-subtle bg-surface-2 p-3 text-sm text-text-2">
      <p className="font-medium text-text">The worker is waiting for database migrations</p>
      <p>
        The database schema is behind this release, so the worker runs no syncs, correlation or graph build until the
        migrations are applied. Run the migrate job; the worker starts by itself once it completes.
      </p>
      {pending && pending.length > 0 && (
        <p className="mt-1 text-xs text-text-3">Pending: {pending.join(", ")}</p>
      )}
    </aside>
  );
}
