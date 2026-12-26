import { describe, expect, test } from "vitest";
import { driftKindCount, mergeDriftReads } from "./driftCounts";
import type { DriftEvent } from "./queries";

const ev = (kind: DriftEvent["kind"], asset_id: string): DriftEvent => ({
  kind, asset_id, asset_name: asset_id, asset_type: "ec2_instance", provider: "aws", account_id: "123456789012",
  detected_at: "2026-06-14T00:00:00Z", findings_count: 0, max_score: 0, findings_known: true, score_known: true,
} as DriftEvent);

describe("driftKindCount", () => {
  const capped = { events: [ev("new_asset", "a"), ev("new_asset", "b")], truncated: true };
  test.each([
    ["an uncapped feed counts its own events", { events: [ev("changed", "a")] }, false, undefined, { known: true, n: 1, atLeast: false }],
    ["an uncapped feed with none of the kind is a known 0", { events: [ev("new_asset", "a")] }, false, undefined, { known: true, n: 0, atLeast: false }],
    ["a capped feed never counts the kind it left out as 0", capped, true, undefined, { known: false }],
    ["a capped feed takes the kind's own read", capped, true, { events: [ev("changed", "c")] }, { known: true, n: 1, atLeast: false }],
    ["a capped kind read is a floor", capped, true, { events: [ev("changed", "c")], truncated: true }, { known: true, n: 1, atLeast: true }],
  ])("%s", (_name, feed, feedCapped, own, want) => {
    expect(driftKindCount("changed", feed, feedCapped, own)).toEqual(want);
  });
});

test("mergeDriftReads adds the events a capped feed left out, once each", () => {
  const feed = { events: [ev("new_asset", "a"), ev("changed", "b")], truncated: true };
  const changed = { events: [ev("changed", "b"), ev("changed", "c")] };
  expect(mergeDriftReads(feed, changed, undefined).map((e) => `${e.kind}:${e.asset_id}`))
    .toEqual(["new_asset:a", "changed:b", "changed:c"]);
});
