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
    default:
      return "graph status unknown";
  }
}
