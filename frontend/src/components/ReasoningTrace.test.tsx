import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import type { FindingContext } from "../lib/api";
import { ReasoningTrace, blastStepDetail } from "./ReasoningTrace";

type Reasoning = NonNullable<FindingContext["reasoning"]>;

const base = {
  action_class: "observe",
  summary: "Observe the package",
  rationale: "A measured zero blast radius and no exposure.",
  outcome: "observed",
} as Reasoning;

// A decision that recorded 0 reachable assets the live walk no longer stands
// behind says why, and flags the rationale written over that zero.
test("a withdrawn zero blast radius says why and flags the rationale", () => {
  render(<ReasoningTrace reasoning={{ ...base, blast_radius: 0, blast_radius_known: false,
    blast_radius_unmeasured_reason: "a package has no blast radius of its own" }} />);
  expect(screen.getByText(/recorded 0 reachable assets, which does not hold: a package has no blast radius of its own/)).toBeInTheDocument();
  expect(screen.getByText(/reasoned over a blast radius of 0 that is now unmeasured/)).toBeInTheDocument();
  expect(screen.queryByText(/walk failed at decision time/)).not.toBeInTheDocument();
});

test("a walk that failed at decision time says so, with no rationale caveat", () => {
  render(<ReasoningTrace reasoning={{ ...base, blast_radius: 0, blast_radius_known: false }} />);
  expect(screen.getByText(/walk failed at decision time/)).toBeInTheDocument();
  expect(screen.queryByText(/now unmeasured/)).not.toBeInTheDocument();
});

test("a measured count is shown as measured", () => {
  render(<ReasoningTrace reasoning={{ ...base, blast_radius: 3, blast_radius_known: true }} />);
  expect(screen.getByText(/^3 reachable assets/)).toBeInTheDocument();
  expect(screen.queryByText(/now unmeasured/)).not.toBeInTheDocument();
});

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

// A floor says so. A zero floor is no answer ("at least 0" reads as touches
// nothing), so it reads unmeasured, as the score factor does.
test("a lower-bound decision blast reads at least, and a zero floor reads unmeasured", () => {
  const zero = blastStepDetail({ blast_radius: 0, blast_radius_known: true, blast_radius_lower_bound_reason: "data-plane grants are not modelled" });
  expect(zero).toMatch(/^Blast radius unmeasured: nothing modelled is reachable from it, but that is a lower bound \(data-plane grants are not modelled\)/);
  expect(zero).not.toContain("at least 0");
  const floor = blastStepDetail({ blast_radius: 2, blast_radius_known: true, blast_radius_lower_bound_reason: "data-plane grants are not modelled" });
  expect(floor).toMatch(/^at least 2 reachable assets/);
  expect(floor).toContain("a lower bound: data-plane grants are not modelled");
  expect(blastStepDetail({ blast_radius: 3, blast_radius_known: true })).toMatch(/^3 reachable assets/);
});

// A plan decided under older reasoning logic is never presented as the current
// rationale: the trace names it superseded, with its version, and says a fresh
// decision is queued.
test("a stale plan reads as superseded, with its version, never as the current plan", () => {
  render(<ReasoningTrace reasoning={{ ...base, summary: "", rationale: "", stale: true, logic_version: "v2",
    current_logic_version: "v7", stale_summary: "The role is not privileged", requeued: true,
    stale_reason: "decided under reasoning logic v2; the current logic is v7" }} />);
  expect(screen.getByText(/^Superseded plan \(reasoning logic v2, current v7\): The role is not privileged/)).toBeInTheDocument();
  expect(screen.getByText(/^Stale: decided under reasoning logic v2; the current logic is v7\. A fresh decision is queued\./)).toBeInTheDocument();
  expect(screen.queryByText(/^The role is not privileged/)).not.toBeInTheDocument();
});
