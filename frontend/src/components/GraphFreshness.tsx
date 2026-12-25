import type { GraphStatus } from "../lib/api";
import { formatDateTime, timeAgo } from "../lib/format";

// graphFreshnessText says how old the serving graph is and, when the worker
// reports its sweep cadence, whether it is behind (GET /api/graph/status
// behind, the same verdict get_graph_stats returns). It is undefined when no
// build time is known: an unknown age is never shown as fresh.
export function graphFreshnessText(status: GraphStatus | undefined): { text: string; behind: boolean } | undefined {
  if (!status?.last_built_at) return undefined;
  const age = `Graph built ${timeAgo(status.last_built_at)}`;
  const every = status.refresh_interval_seconds;
  if (status.behind && every) {
    return { text: `${age}: behind, it refreshes every ${Math.round(every / 60)}m, so recent changes are not in graph answers yet`, behind: true };
  }
  if (status.behind === undefined) return { text: `${age} (refresh cadence not reported, so whether it is behind is unknown)`, behind: false };
  return { text: age, behind: false };
}

// GraphFreshness renders graphFreshnessText beside graph results.
export function GraphFreshness({ status, className = "" }: { status: GraphStatus | undefined; className?: string }) {
  const f = graphFreshnessText(status);
  if (!f) return null;
  return (
    <span className={`text-[11px] ${f.behind ? "text-amber" : "text-text-3"} ${className}`}
      title={status?.last_built_at ? formatDateTime(status.last_built_at) : undefined}>
      {f.text}
    </span>
  );
}
