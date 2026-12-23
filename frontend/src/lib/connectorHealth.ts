import type { Connector } from "./api";

// ConnectorHealth is the server's connector.Health, the one definition of
// "synced": Home's "N/M connectors synced", the connectors page's chips, the
// estate overview and list_connectors all count with it.
export type ConnectorHealth = Connector["health"];

export function connectorHealth(c: Pick<Connector, "health">): ConnectorHealth {
  return c.health;
}

export function countConnectorHealth(list: Pick<Connector, "health">[]): Record<ConnectorHealth, number> {
  const counts: Record<ConnectorHealth, number> = { ok: 0, partial: 0, stale: 0, pending: 0, error: 0 };
  for (const c of list) counts[connectorHealth(c)]++;
  return counts;
}
