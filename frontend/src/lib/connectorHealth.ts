import type { Connector } from "./api";

// ConnectorHealth is the server's connector.Health, the one definition of
// "synced": Home's "N/M connectors synced", the connectors page's chips, AWS
// Organizations members, the estate overview and list_connectors all use it.
export type ConnectorHealth = Connector["health"];

export const HEALTH_TONE: Record<ConnectorHealth, "ok" | "warning" | "error"> = {
  ok: "ok", partial: "warning", stale: "error", pending: "warning", error: "error", disabled: "warning",
};

export function countConnectorHealth(list: Pick<Connector, "health">[]): Record<ConnectorHealth, number> {
  const counts: Record<ConnectorHealth, number> = { ok: 0, partial: 0, stale: 0, pending: 0, error: 0, disabled: 0 };
  for (const c of list) counts[c.health]++;
  return counts;
}
