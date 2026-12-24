import { expect, test } from "vitest";
import { blastStepDetail } from "./ReasoningTrace";

// The decision trace's count is the decision-time walk; the score factor and the
// page's blast panel are later walks. The trace says which one it is and names
// a live count that differs, so "3" in the trace never sits unlabelled beside
// "1 reachable asset" in the factors.
test("the decision-time blast count is labelled and names a different live count", () => {
  const detail = blastStepDetail({ blast_radius: 3, blast_radius_known: true }, { count: 1, known: true });
  expect(detail).toMatch(/^3 reachable assets when the decision was made/);
  expect(detail).toMatch(/live walk now reaches 1/);
});

test("an agreeing live count adds nothing, and one asset is singular", () => {
  const detail = blastStepDetail({ blast_radius: 1, blast_radius_known: true }, { count: 1, known: true });
  expect(detail).toMatch(/^1 reachable asset when/);
  expect(detail).not.toMatch(/live walk/);
});

test("a failed live walk is not offered as a comparison", () => {
  expect(blastStepDetail({ blast_radius: 3 }, { count: 0, known: false })).not.toMatch(/live walk/);
});

test("an unmeasured decision walk says so", () => {
  expect(blastStepDetail({ blast_radius: 0, blast_radius_known: false })).toMatch(/^Unmeasured/);
});
