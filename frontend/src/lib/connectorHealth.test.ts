import { expect, test } from "vitest";
import { countConnectorHealth } from "./connectorHealth";

// Home's "N/M synced" is counts.ok over the list; every connector lands in
// exactly one bucket, so the chips and Home's issue line add up to the total.
test("every connector lands in exactly one bucket", () => {
  const list = (["ok", "partial", "partial", "stale", "error", "pending", "disabled"] as const).map((health) => ({ health }));
  const counts = countConnectorHealth(list);
  expect(counts).toEqual({ ok: 1, partial: 2, stale: 1, pending: 1, error: 1, disabled: 1 });
  expect(Object.values(counts).reduce((a, b) => a + b, 0)).toBe(list.length);
});
