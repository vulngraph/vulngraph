import { expect, test } from "vitest";
import { connectorHealth, countConnectorHealth } from "./connectorHealth";

const ok = { sync_status: "ok", stale: false, partially_stale: false } as const;

test.each([
  ["a complete recent sync", ok, "ok"],
  ["an empty sync note", { ...ok, sync_error: "" }, "ok"],
  ["a partial-sync note (missing permission)", { ...ok, sync_error: "AccessDenied" }, "partial"],
  ["a streak of partial syncs", { ...ok, partially_stale: true }, "partial"],
  ["no success in the stale window", { ...ok, stale: true, partially_stale: true }, "stale"],
  ["a pending first sync", { ...ok, sync_status: "pending" }, "pending"],
  ["a failed sync", { ...ok, sync_status: "error", sync_error: "bad creds", stale: true }, "error"],
] as const)("%s is %s", (_name, c, want) => {
  expect(connectorHealth(c)).toBe(want);
});

// Home's "N/M synced" is counts.ok over the list; every connector lands in
// exactly one bucket, so the chips and Home's issues add up to the total.
test("every connector lands in exactly one bucket", () => {
  const list = [ok, { ...ok, sync_error: "x" }, { ...ok, stale: true }, { ...ok, sync_status: "error" }, { ...ok, sync_status: "pending" }];
  const counts = countConnectorHealth(list);
  expect(counts).toEqual({ ok: 1, partial: 1, stale: 1, pending: 1, error: 1 });
  expect(Object.values(counts).reduce((a, b) => a + b, 0)).toBe(list.length);
});
