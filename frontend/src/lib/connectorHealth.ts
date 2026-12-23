import type { Connector } from "./api";

// ConnectorHealth is the one definition of "synced" that Home and the
// connectors page both count with, so the two never disagree.
//
// sync_status stays "ok" for a connector that is stale (no success inside the
// stale window) or whose sync finished Partial: sync_error beside "ok" is the
// partial-sync note (a skipped region, a missing permission), and
// partially_stale is a streak of such syncs. Neither is "ok".
export type ConnectorHealth = "ok" | "partial" | "stale" | "pending" | "error";

export function connectorHealth(c: Pick<Connector, "sync_status" | "sync_error" | "stale" | "partially_stale">): ConnectorHealth {
  if (c.sync_status === "error") return "error";
  if (c.sync_status === "pending") return "pending";
  if (c.stale) return "stale";
  if (c.partially_stale || (c.sync_error ?? "") !== "") return "partial";
  return "ok";
}

export function countConnectorHealth(list: Parameters<typeof connectorHealth>[0][]): Record<ConnectorHealth, number> {
  const counts: Record<ConnectorHealth, number> = { ok: 0, partial: 0, stale: 0, pending: 0, error: 0 };
  for (const c of list) counts[connectorHealth(c)]++;
  return counts;
}
