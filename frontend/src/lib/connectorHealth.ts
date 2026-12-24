import type { Connector } from "./api";

// ConnectorHealth is the server's connector.Health, the one definition of
// "synced": Home's "N/M connectors synced", the connectors page's chips, AWS
// Organizations members, the estate overview and list_connectors all use it.
export type ConnectorHealth = Connector["health"];

export const HEALTH_TONE: Record<ConnectorHealth, "ok" | "warning" | "error"> = {
  ok: "ok", partial: "warning", stale: "error", pending: "warning", error: "error", disabled: "warning",
};

// A refused credential or a missing permission, as AWS, GCP, Azure, GitHub and
// Kubernetes word it.
const CREDENTIAL_ERROR = /access ?denied|unauthori[sz]ed|forbidden|\b40[13]\b|not authori[sz]ed|authorizationfailed|permission|credential|invalid.?(client.?)?token|expired.?token|token.{0,20}expired|signaturedoesnotmatch|invalid_grant|invalid_client|assume.?role|sts:|bad credentials|security token/i;

// An interrupted read: the sync was cancelled or ran out of time, not refused.
const INTERRUPTED_ERROR = /context canceled|context deadline exceeded|timed? ?out|timeout/i;

// syncFailureAdvice is the next step shown under a failed sync. Credential
// advice is given only for a credential or permission error: telling a person
// to check credentials after a cancelled storage read sends them to the wrong
// place.
export function syncFailureAdvice(error: string): string {
  if (CREDENTIAL_ERROR.test(error)) return "Check the connector's credentials and permissions, then sync again.";
  if (INTERRUPTED_ERROR.test(error)) {
    return "The sync was interrupted (a read was cancelled or timed out), not refused: the next scheduled sweep retries it, or sync again now.";
  }
  return "Sync again; if it fails the same way, the error above names the step that failed.";
}

export function countConnectorHealth(list: Pick<Connector, "health">[]): Record<ConnectorHealth, number> {
  const counts: Record<ConnectorHealth, number> = { ok: 0, partial: 0, stale: 0, pending: 0, error: 0, disabled: 0 };
  for (const c of list) counts[c.health]++;
  return counts;
}
