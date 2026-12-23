import type { GraphStatus } from "./api";

// Copy for the graph engine's state, keyed on what GET /api/graph/status
// measured. `ready` is a completed, non-empty build, not merely a configured
// engine; an unread status is unknown, never ready.

// graphNotReadyNotice is the Explore banner text, or null while a built graph
// is serving.
export function graphNotReadyNotice(status: GraphStatus | undefined): string | null {
  if (!status || status.ready) return null;
  switch (status.state) {
    case "not_configured":
      return "No graph engine configured — Cypher queries are unavailable on this deployment.";
    case "unknown":
      return "Graph engine state unknown — its build state could not be read, so results may be empty or queries may fail.";
    case "waiting_for_migrations":
      return "Graph engine is waiting for database migrations — no graph has been built, so queries fail until the migrate job has run.";
    default:
      return "Graph engine not ready — on restart the graph engine restores its saved snapshot, and rebuilds from ClickHouse only when the snapshot is missing or stale. Until a graph with nodes is loaded, queries return empty or fail.";
  }
}

// graphStateLabel is the short form for the Home footer.
export function graphStateLabel(status: GraphStatus | undefined): string {
  switch (status?.state) {
    case "ready":
      return "graph ready";
    case "not_ready":
      return "graph not ready";
    case "not_configured":
      return "graph engine not configured";
    case "waiting_for_migrations":
      return "graph waiting for migrations";
    default:
      return "graph status unknown";
  }
}

// A graph engine loads only assets that have relationships, so a node count far
// below the inventory size is normal. What is not normal is a "ready" graph with
// almost no nodes next to a real inventory: an inventory of this size always
// has some relationships, so the graph was built from nothing and correlation
// has not run yet. The thresholds are deliberately loose to avoid false alarms.
export const GRAPH_TRIVIAL_NODES = 5;
export const GRAPH_MIN_INVENTORY = 25;

export const GRAPH_UNBUILT_NOTICE =
  "Graph holds almost no assets compared with your inventory — correlation may not have run yet.";

// graphUnbuiltNotice is the notice for a ready-but-hollow graph, or null when
// the graph is not ready (graphNotReadyNotice covers that) or a count is unread.
export function graphUnbuiltNotice(
  status: GraphStatus | undefined,
  assetTotal: number | undefined,
): string | null {
  if (!status?.ready || status.node_count === undefined || assetTotal === undefined) return null;
  if (assetTotal < GRAPH_MIN_INVENTORY || status.node_count >= GRAPH_TRIVIAL_NODES) return null;
  return GRAPH_UNBUILT_NOTICE;
}

// The blast-radius walk runs over stored edges, not the graph engine, so a
// successful response is a measurement whatever the engine's state; only a
// failed query leaves reach unmeasured.
export const REACH_NOT_MEASURED = "Reachability not measured: the query failed";
