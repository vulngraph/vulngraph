import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import type { Belief } from "../lib/api";
import { BeliefPanel, shownStatus } from "./BeliefPanel";

const belief = {
  finding_id: "f", severity: "high", confidence: "high", status: "confirmed", provenance: "deterministic",
  claim: "elevated", evidence: [{ clause: "score", source: "enrich_score", fact: "65/high" }],
} as unknown as Belief;

// A stored confirmed belief beside an unmeasured blast walk reads proposed,
// unless a page floor (KEV, active compromise) confirmed it on its own.
test("confirmed needs a measured blast or a page floor", () => {
  expect(shownStatus(belief, false)).toBe("confirmed");
  expect(shownStatus(belief, true)).toBe("proposed");
  const floored = { ...belief, evidence: [...(belief.evidence ?? []), { clause: "floor", source: "enrich_score", fact: "page_floor" }] } as Belief;
  expect(shownStatus(floored, true)).toBe("confirmed");
  expect(shownStatus({ ...belief, status: "proposed" } as Belief, false)).toBe("proposed");
});

test("the chip shows proposed at medium when the blast is unmeasured", () => {
  render(<BeliefPanel belief={belief} blastUnmeasured />);
  expect(screen.getByText("proposed")).toBeInTheDocument();
  expect(screen.queryByText("confirmed")).not.toBeInTheDocument();
  expect(screen.getByText("medium")).toBeInTheDocument();
});
