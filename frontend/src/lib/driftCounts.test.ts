import { expect, test } from "vitest";
import { mergeDriftReads } from "./driftCounts";
import type { DriftEvent } from "./queries";

const ev = (kind: DriftEvent["kind"], asset_id: string): DriftEvent => ({
  kind, asset_id, asset_name: asset_id, asset_type: "ec2_instance", provider: "aws", account_id: "123456789012",
  detected_at: "2026-06-14T00:00:00Z", findings_count: 0, max_score: 0, findings_known: true, score_known: true,
} as DriftEvent);

test("mergeDriftReads adds the events a capped feed left out, once each", () => {
  const feed = { events: [ev("new_asset", "a"), ev("changed", "b")], truncated: true };
  const changed = { events: [ev("changed", "b"), ev("changed", "c")] };
  expect(mergeDriftReads(feed, changed, undefined).map((e) => `${e.kind}:${e.asset_id}`))
    .toEqual(["new_asset:a", "changed:b", "changed:c"]);
});
