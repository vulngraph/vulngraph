import type { Connector } from "./api";

// ConnectorHealth is the server's connector.Health, the one definition of
// "synced": Home's "N/M connectors synced", the connectors page's chips, AWS
// Organizations members, the estate overview and list_connectors all use it.
export type ConnectorHealth = Connector["health"];

// in_progress is amber: a sync a time or rate budget cut short (or an AWS
// region the collector cannot reach) that the next sync continues. partial is
// red: something left unread for any other cause (a missing permission, a
// failed read, or one nobody classified), which amber must not hide.
// interrupted is amber: a worker restart (a deploy) cut the last sync off; the
// next sweep retries it, and a second interruption in a row comes back as error.
export const HEALTH_TONE: Record<ConnectorHealth, "ok" | "warning" | "error"> = {
  ok: "ok", in_progress: "warning", partial: "error", stale: "error", pending: "warning", error: "error",
  interrupted: "warning", disabled: "warning",
};

export const HEALTH_LABEL: Record<ConnectorHealth, string> = {
  ok: "ok", in_progress: "in progress", partial: "partial", stale: "stale", pending: "pending", error: "error",
  interrupted: "interrupted, retrying", disabled: "disabled",
};

type ScopeRead = NonNullable<Connector["scope_reads"]>[number];

// lastFullReads says when the connector's parts (regions, repositories) were
// last read in full: the oldest, the newest and how many. Unknown when the
// reads could not be loaded, and "none" is never inferred from that.
export function lastFullReads(c: Pick<Connector, "scope_reads" | "scope_reads_total" | "scope_reads_unknown">):
  | { kind: "unknown" }
  | { kind: "none" }
  | { kind: "known"; count: number; oldest: ScopeRead; newest: ScopeRead } {
  if (c.scope_reads_unknown) return { kind: "unknown" };
  const reads = c.scope_reads ?? [];
  if (reads.length === 0) return { kind: "none" };
  const sorted = [...reads].sort((a, b) => a.read_at.localeCompare(b.read_at));
  return { kind: "known", count: Math.max(c.scope_reads_total ?? 0, sorted.length), oldest: sorted[0], newest: sorted[sorted.length - 1] };
}

// A refused credential or a missing permission, as AWS, GCP, Azure, GitHub and
// Kubernetes word it.
const CREDENTIAL_ERROR = /access ?denied|unauthori[sz]ed|forbidden|\b40[13]\b|not authori[sz]ed|authorizationfailed|permission|credential|invalid.?(client.?)?token|expired.?token|token.{0,20}expired|signaturedoesnotmatch|invalid_grant|invalid_client|assume.?role|sts:|bad credentials|security token/i;

// An interrupted read: the sync was cancelled or ran out of time, not refused.
const INTERRUPTED_ERROR = /context canceled|context deadline exceeded|timed? ?out|timeout/i;

// syncFailureAdvice is the next step shown under a failed sync. Credential
// advice is given only for a credential or permission error: telling a person
// to check credentials after a cancelled storage read sends them to the wrong
// place.
// A sync that ran out of its own time: the collection budget, the write
// window or the job's timeout, as the server names them (internal/jobs).
const TIME_LIMIT_ERROR = /time budget|reserved window|hard stop|job's timeout/i;

export function syncFailureAdvice(error: string): string {
  if (CREDENTIAL_ERROR.test(error)) return "Check the connector's credentials and permissions, then sync again.";
  if (TIME_LIMIT_ERROR.test(error)) {
    return "The sync ran out of time (named above), not refused: the next sweep reads first what this one did not. If it keeps failing the same way, the worker is too slow for this connector's size; give it more CPU or memory.";
  }
  if (INTERRUPTED_ERROR.test(error)) {
    return "The sync was interrupted (a read was cancelled or timed out), not refused: the next scheduled sweep retries it, or sync again now.";
  }
  return "Sync again; if it fails the same way, the error above names the step that failed.";
}

export function countConnectorHealth(list: Pick<Connector, "health">[]): Record<ConnectorHealth, number> {
  const counts: Record<ConnectorHealth, number> = {
    ok: 0, in_progress: 0, partial: 0, stale: 0, pending: 0, error: 0, interrupted: 0, disabled: 0,
  };
  for (const c of list) counts[c.health]++;
  return counts;
}
