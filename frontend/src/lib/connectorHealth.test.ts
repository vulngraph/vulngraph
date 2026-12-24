import { expect, test } from "vitest";
import { countConnectorHealth, syncFailureAdvice } from "./connectorHealth";

// Home's "N/M synced" is counts.ok over the list; every connector lands in
// exactly one bucket, so the chips and Home's issue line add up to the total.
test("every connector lands in exactly one bucket", () => {
  const list = (["ok", "partial", "partial", "stale", "error", "pending", "disabled"] as const).map((health) => ({ health }));
  const counts = countConnectorHealth(list);
  expect(counts).toEqual({ ok: 1, partial: 2, stale: 1, pending: 1, error: 1, disabled: 1 });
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
