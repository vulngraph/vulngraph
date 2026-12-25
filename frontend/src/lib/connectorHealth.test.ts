import { expect, test } from "vitest";
import { HEALTH_TONE, countConnectorHealth, lastFullReads, syncFailureAdvice } from "./connectorHealth";

// Home's "N/M synced" is counts.ok over the list; every connector lands in
// exactly one bucket, so the chips and Home's issue line add up to the total.
test("every connector lands in exactly one bucket", () => {
  const list = (["ok", "in_progress", "partial", "partial", "stale", "error", "pending", "interrupted", "disabled"] as const).map((health) => ({ health }));
  const counts = countConnectorHealth(list);
  expect(counts).toEqual({ ok: 1, in_progress: 1, partial: 2, stale: 1, pending: 1, error: 1, interrupted: 1, disabled: 1 });
  expect(Object.values(counts).reduce((a, b) => a + b, 0)).toBe(list.length);
});

// Every failed sync said "Check your credentials", including a cancelled
// ClickHouse read. Credential advice is for credential and permission errors.
test("credential advice only for credential or permission errors", () => {
  for (const e of [
    "assume role denied",
    "AccessDenied: User is not authorized to perform sts:AssumeRole",
    "GET /installation/repositories: 401 Bad credentials",
    "googleapi: Error 403: The caller does not have permission, forbidden",
    "ExpiredToken: The security token included in the request is expired",
  ]) {
    expect(syncFailureAdvice(e), e).toMatch(/credentials and permissions/);
  }
  for (const e of [
    "Collect: prior GitHub visibility: prior repo metadata: ByIDs: select assets by id: Select: context canceled",
    "collect ec2: context deadline exceeded",
    "Collect: list repos: unexpected EOF",
  ]) {
    expect(syncFailureAdvice(e), e).not.toMatch(/credential/i);
  }
  expect(syncFailureAdvice("Select: context canceled")).toMatch(/interrupted/);
});

// A sync that ran out of its own time says so, not "the next sweep retries it"
// as if a read had been cancelled at random.
test("a named time limit gets its own advice", () => {
  for (const e of [
    "the sync's write phase exceeded its reserved window (10m0s): load-set marker: Begin: context deadline exceeded",
    "the sync job's timeout ended it (30m0s): Collect: context deadline exceeded",
    "collection exceeded its time budget (20m0s): Collect: context deadline exceeded",
    "the sync reached its job's hard stop (the rescue deadline): load-set marker: Begin: context deadline exceeded",
  ]) {
    expect(syncFailureAdvice(e), e).toMatch(/ran out of time/);
  }
});

// Amber is only for a sync a budget cut short; a partial sync for any other
// cause is red with the failures, so amber never hides one.
test("in progress is amber, partial is red with real failures", () => {
  expect(HEALTH_TONE.in_progress).toBe("warning");
  expect(HEALTH_TONE.pending).toBe("warning");
  expect(HEALTH_TONE.interrupted).toBe("warning");
  for (const h of ["partial", "stale", "error"] as const) expect(HEALTH_TONE[h], h).toBe("error");
});

test("last full reads: unknown is never none", () => {
  expect(lastFullReads({ scope_reads_unknown: true })).toEqual({ kind: "unknown" });
  expect(lastFullReads({})).toEqual({ kind: "none" });
  const reads = lastFullReads({
    scope_reads: [
      { scope: "org/b", read_at: "2026-12-01T10:00:00Z" },
      { scope: "org/a", read_at: "2026-12-01T08:00:00Z" },
    ],
  });
  expect(reads).toMatchObject({ kind: "known", count: 2, oldest: { scope: "org/a" }, newest: { scope: "org/b" } });
});

test("last full reads counts every part, not only the oldest listed", () => {
  expect(lastFullReads({ scope_reads: [{ scope: "org/a", read_at: "2026-12-01T08:00:00Z" }], scope_reads_total: 1200 })).toMatchObject({ kind: "known", count: 1200 });
});
